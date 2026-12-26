<?php

declare(strict_types=1);

namespace FormSpamChecker\Storage;

use FormSpamChecker\Exception\StorageException;
use JsonException;
use Override;

/**
 * File-backed storage with advisory locking and atomic in-place counters.
 *
 * Why files: a form handler must work on shared hosting and on servers where
 * no Redis, APCu or writable database is available. Every entry is a small
 * JSON file named after a SHA-256 of the key; increment happens under an
 * exclusive lock on that file, so concurrent PHP-FPM workers cannot lose
 * updates.
 */
final class FileStorage implements StorageInterface
{
    private readonly string $directory;

    /**
     * Probability (percent) of running a garbage-collection sweep per write.
     */
    private readonly int $gcPercent;

    /**
     * @throws \FormSpamChecker\Exception\StorageException
     */
    public function __construct(string $directory, int $gcPercent = 2)
    {
        $this->directory = rtrim($directory, '/\\');
        $this->gcPercent = max(0, min(100, $gcPercent));

        if (!is_dir($this->directory)) {
            if (!@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
                throw new StorageException(\sprintf('Cannot create storage directory: %s', $this->directory));
            }
            @chmod($this->directory, 0700);
        } elseif (\function_exists('posix_geteuid')) {
            $owner = @fileowner($this->directory);
            if ($owner !== false && $owner !== posix_geteuid()) {
                throw new StorageException(\sprintf(
                    'Storage directory belongs to another user: %s',
                    $this->directory,
                ));
            }

            $perms = @fileperms($this->directory);
            if ($perms !== false && basename($this->directory) === 'php-form-spam-checker' && ($perms & 0o007) !== 0) {
                throw new StorageException(\sprintf(
                    'Storage directory is writable by other users: %s (chmod 0700)',
                    $this->directory,
                ));
            }
        }

        if (!is_writable($this->directory)) {
            throw new StorageException(\sprintf('Storage directory is not writable: %s', $this->directory));
        }
    }

    /**
     * @throws \FormSpamChecker\Exception\StorageException
     */
    #[Override]
    public function increment(string $key, int $ttl): int
    {
        return $this->lockedUpdate($key, $ttl, static function (?int $count): array {
            return [($count ?? 0) + 1, null];
        }, true);
    }

    /**
     * @throws \FormSpamChecker\Exception\StorageException
     */
    #[Override]
    public function set(string $key, string $value, int $ttl): void
    {
        $this->lockedUpdate($key, $ttl, static fn(): array => [null, $value], false);
    }

    #[Override]
    public function get(string $key): ?string
    {
        $file = $this->path($key);

        if (is_link($file) || !is_file($file)) {
            return null;
        }

        $handle = @fopen($file, 'rb');
        if ($handle === false) {
            return null;
        }

        try {
            if (!flock($handle, LOCK_SH)) {
                return null;
            }
            $raw = stream_get_contents($handle);
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }

        $entry = $this->decode($raw === false ? '' : $raw);

        if ($entry === null || $entry['expires'] <= time()) {
            return null;
        }

        return $entry['value'];
    }

    #[Override]
    public function delete(string $key): void
    {
        $file = $this->path($key);
        if (is_file($file)) {
            @unlink($file);
        }
    }

    #[Override]
    public function gc(): void
    {
        $now = time();
        $files = glob($this->directory . DIRECTORY_SEPARATOR . '*.json');

        if ($files === false) {
            return;
        }

        foreach ($files as $file) {
            if (is_link($file)) {
                continue;
            }

            $mtime = @filemtime($file);

            $handle = @fopen($file, 'r+b');
            if ($handle === false) {
                continue;
            }

            $retryUnlink = false;

            try {
                // Exclusive lock: re-read and unlink while holding it so a
                // concurrent lockedUpdate() cannot refresh the entry between
                // the expiry check and the deletion.
                if (!flock($handle, LOCK_EX)) {
                    continue;
                }

                rewind($handle);
                $raw = stream_get_contents($handle);

                if ($raw === false) {
                    continue;
                }

                if ($raw === '' && $mtime !== false && $mtime > $now - 60) {
                    continue;
                }

                $entry = $this->decode($raw);
                if ($entry === null || $entry['expires'] <= $now) {
                    // Windows cannot unlink an open file: retry after closing.
                    $retryUnlink = !@unlink($file);
                }
            } finally {
                flock($handle, LOCK_UN);
                fclose($handle);
            }

            if ($retryUnlink) {
                @unlink($file);
            }
        }
    }

    private function path(string $key): string
    {
        return $this->directory . DIRECTORY_SEPARATOR . hash('sha256', $key) . '.json';
    }

    /**
     * @param  callable(?int): array{0: int|null, 1: string|null} $mutator
     * @param  bool                                               $preserveExpiry keep an alive entry's expiry (fixed window counter)
     * @throws \FormSpamChecker\Exception\StorageException
     */
    private function lockedUpdate(string $key, int $ttl, callable $mutator, bool $preserveExpiry): int
    {
        $file = $this->path($key);

        if (is_link($file)) {
            throw new StorageException(\sprintf('Refusing to write through a symlink: %s', $file));
        }

        $handle = @fopen($file, 'c+b');

        if ($handle === false) {
            throw new StorageException(\sprintf('Cannot open storage entry for writing: %s', $file));
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new StorageException(\sprintf('Cannot lock storage entry: %s', $file));
            }

            $raw = stream_get_contents($handle);
            $existing = $this->decode($raw === false ? '' : $raw);
            $now = time();
            $alive = $existing !== null && $existing['expires'] > $now;
            $current = $alive ? (int) $existing['value'] : null;
            $expires = $preserveExpiry && $alive ? $existing['expires'] : $now + max(1, $ttl);

            [$count, $value] = $mutator($current);

            try {
                $payload = json_encode([
                    'value' => $value ?? (string) $count,
                    'expires' => $expires,
                ], JSON_THROW_ON_ERROR);
            } catch (JsonException $exception) {
                throw new StorageException(
                    \sprintf('Cannot encode storage entry %s: %s', $file, $exception->getMessage()),
                    0,
                    $exception,
                );
            }

            if (!ftruncate($handle, 0)) {
                throw new StorageException(\sprintf('Cannot truncate storage entry: %s', $file));
            }
            rewind($handle);
            if (fwrite($handle, $payload) !== \strlen($payload)) {
                throw new StorageException(\sprintf('Cannot write storage entry: %s', $file));
            }
            if (!fflush($handle)) {
                throw new StorageException(\sprintf('Cannot flush storage entry: %s', $file));
            }
            flock($handle, LOCK_UN);

            if ($this->gcPercent > 0 && random_int(1, 100) <= $this->gcPercent) {
                $this->gc();
            }

            return $count ?? (int) ($value ?? 0);
        } finally {
            fclose($handle);
        }
    }

    /**
     * @return array{value: string, expires: int}|null
     */
    private function decode(string $raw): ?array
    {
        if ($raw === '') {
            return null;
        }

        try {
            $data = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (!\is_array($data)
            || !isset($data['value'], $data['expires'])
            || !\is_int($data['expires'])
            || !\is_scalar($data['value'])
        ) {
            return null;
        }

        return ['value' => (string) $data['value'], 'expires' => $data['expires']];
    }
}
