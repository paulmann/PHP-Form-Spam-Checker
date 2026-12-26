<?php

declare(strict_types=1);

namespace FormSpamChecker\Cache;

use Override;

/**
 * Process-local array cache, for tests and single-request CLI runs.
 * @psalm-api
 */
final class ArrayCache implements CacheInterface
{
    /**
     * @var array<string, array{value: mixed, expires: int}>
     */
    private array $entries = [];

    public function __construct(private ?int $now = null) {}

    private function now(): int
    {
        return $this->now ?? time();
    }

    #[Override]
    public function get(string $key): mixed
    {
        $entry = $this->liveEntry($key);

        return $entry === null ? null : $entry['value'];
    }

    /**
     * @return array{value: mixed, expires: int}|null
     */
    private function liveEntry(string $key): ?array
    {
        $entry = $this->entries[$key] ?? null;

        if ($entry === null) {
            return null;
        }

        if ($entry['expires'] !== 0 && $entry['expires'] <= $this->now()) {
            unset($this->entries[$key]);

            return null;
        }

        return $entry;
    }

    #[Override]
    public function set(string $key, mixed $value, int $ttl = 0): void
    {
        $this->entries[$key] = [
            'value' => $value,
            'expires' => $ttl > 0 ? $this->now() + $ttl : 0,
        ];
    }

    #[Override]
    public function has(string $key): bool
    {
        return $this->liveEntry($key) !== null;
    }

    #[Override]
    public function delete(string $key): void
    {
        unset($this->entries[$key]);
    }

    /**
     * Advance the internal clock without sleeping (tests).
     */
    public function travel(int $seconds): void
    {
        $this->now = $this->now() + $seconds;
    }
}
