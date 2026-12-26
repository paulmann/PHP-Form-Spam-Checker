<?php

declare(strict_types=1);

namespace FormSpamChecker\Integration;

use RuntimeException;
use Throwable;

/**
 * Per-site configuration lookup shared by FormGuard, WafGuard and
 * bin/spam-doctor.
 *
 * Resolution order for a host name:
 *
 *  1. an explicit `<host>.php` file (direct);
 *  2. a file whose configuration names the host in `site` (source "site") or
 *     lists it in `aliases` / `hosts` (source "alias");
 *  3. `default.php`.
 *
 * The canonical site name stays the `site` value of the configuration (or the
 * requested host when `site` is absent), so storage, logs and the rejected
 * registry of an alias request are the same as for the canonical host.
 */
final class SiteConfig
{
    /**
     * Loaded files keyed by path with the mtime they were read at: on a
     * PHP-FPM worker the file is parsed once and a changed file is picked up
     * without a restart.
     *
     * @var array<string, array{mtime: int, size: int|false, data: mixed}>
     */
    private static array $cache = [];

    /**
     * @var array<string, true>
     */
    private static array $warned = [];

    private static int $warnedWindow = 0;

    /**
     * Locate the configuration file for a host.
     *
     * @throws RuntimeException
     * @return array{file: string, source: string, raw: mixed}|null null when
     *                                                              neither a site file nor default.php exists
     */
    public static function locate(string $site, string $configDir): ?array
    {
        $dir = rtrim($configDir, '/\\');
        $host = self::normaliseHost($site);
        $validHost = self::isValidHost($host);

        if (!$validHost) {
            self::warnInvalidHost($host);
            $host = '';
        }

        if ($host !== '') {
            // Explicit <host>.php first (exact name, then the historical slug
            // that drops a leading www. — www.example.ru finds example.ru.php).
            foreach (array_values(array_unique([$host, self::slug($host)])) as $name) {
                if (!self::isValidSlugName($name)) {
                    continue;
                }

                $direct = $dir . DIRECTORY_SEPARATOR . $name . '.php';

                if (is_file($direct) && self::isInsideConfigDir($direct, $dir)) {
                    return ['file' => $direct, 'source' => 'direct', 'raw' => self::load($direct)];
                }
            }

            $alias = self::findByAlias($host, $dir);

            if ($alias !== null) {
                return ['file' => $alias['file'], 'source' => $alias['source'], 'raw' => self::load($alias['file'])];
            }
        }

        $default = $dir . DIRECTORY_SEPARATOR . 'default.php';

        if (is_file($default) && self::isInsideConfigDir($default, $dir)) {
            return ['file' => $default, 'source' => 'default', 'raw' => self::load($default)];
        }

        return null;
    }

    /**
     * Read a PHP configuration file with a per-process cache keyed by path and
     * mtime.
     *
     * @throws RuntimeException when the file is not readable
     */
    public static function load(string $file): mixed
    {
        clearstatcache(true, $file);
        $mtime = @filemtime($file);
        $size = @filesize($file);

        if ($mtime === false) {
            throw new RuntimeException(\sprintf('configuration file is not readable: %s', $file));
        }

        $cached = self::$cache[$file] ?? null;

        if (\is_array($cached) && $cached['mtime'] === $mtime && $cached['size'] === $size) {
            return $cached['data'];
        }

        /**
         * @var mixed $data
         * @psalm-suppress UnresolvableInclude
         */
        $data = require $file;

        self::$cache[$file] = ['mtime' => $mtime, 'size' => $size, 'data' => $data];

        return $data;
    }

    /**
     * Host name as used for comparisons: lower-case, no port, no trailing dot.
     */
    public static function normaliseHost(string $host): string
    {
        $host = strtolower(trim($host));
        $host = preg_replace('/:\d+$/', '', $host) ?? $host;

        return rtrim($host, '.');
    }

    /**
     * File-system safe form of a site name (leading www. dropped, so a request
     * for www.example.ru finds example.ru.php — the 2.x behaviour).
     */
    public static function slug(string $site): string
    {
        $site = strtolower(trim($site));
        $site = preg_replace('#^www\.#', '', $site) ?? $site;
        $slug = preg_replace('/[^a-z0-9._-]+/', '_', $site) ?? '';
        $slug = preg_replace('/\.{2,}/', '.', $slug) ?? $slug;
        $slug = trim($slug, '.');

        return self::isValidSlugName($slug) ? $slug : 'default';
    }

    /**
     * Whether a host name is safe to use as a configuration file name.
     *
     * Only DNS-style labels are accepted: no slash, backslash, NUL, whitespace,
     * percent-encoding or ".." segment. Anything else resolves through
     * default.php instead of touching the filesystem.
     */
    public static function isValidHost(string $host): bool
    {
        if ($host === '' || \strlen($host) > 253) {
            return false;
        }

        if (preg_match('/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/', $host) !== 1) {
            return false;
        }

        if (str_contains($host, '..')) {
            return false;
        }

        foreach (explode('.', $host) as $label) {
            if ($label === '' || \strlen($label) > 63 || str_starts_with($label, '-') || str_ends_with($label, '-')) {
                return false;
            }
        }

        return true;
    }

    private static function isValidSlugName(string $name): bool
    {
        return $name !== ''
            && $name !== '.'
            && $name !== '..'
            && !str_contains($name, '..')
            && preg_match('/^[a-z0-9][a-z0-9._-]*$/', $name) === 1;
    }

    private static function isInsideConfigDir(string $file, string $dir): bool
    {
        $realDir = realpath($dir);
        $realFile = realpath($file);

        if ($realDir === false || $realFile === false) {
            return false;
        }

        $prefix = rtrim($realDir, '/\\') . DIRECTORY_SEPARATOR;

        if (DIRECTORY_SEPARATOR === '\\') {
            return str_starts_with(strtolower($realFile), strtolower($prefix));
        }

        return str_starts_with($realFile, $prefix);
    }

    private static function warnInvalidHost(string $host): void
    {
        $now = time();

        if (self::$warnedWindow === 0 || $now - self::$warnedWindow >= 60) {
            self::$warned = [];
            self::$warnedWindow = $now;
        }

        if (\count(self::$warned) >= 100) {
            return;
        }

        $key = hash('sha256', $host);

        if (isset(self::$warned[$key])) {
            return;
        }

        self::$warned[$key] = true;
        error_log('[spam-guard] invalid Host value; using the default site configuration');
    }

    /**
     * Scan the directory for a config whose `site`, `aliases` or `hosts` names
     * the requested host.
     *
     * @return array{file: string, source: string}|null
     */
    private static function findByAlias(string $host, string $dir): ?array
    {
        if ($host === '') {
            return null;
        }

        $files = glob($dir . DIRECTORY_SEPARATOR . '*.php');

        if ($files === false) {
            return null;
        }

        sort($files, SORT_STRING);

        $hostsToTry = [$host];
        if (str_starts_with($host, 'www.')) {
            $hostsToTry[] = substr($host, 4);
        }

        foreach ($files as $file) {
            if (basename($file) === 'default.php') {
                continue;
            }

            if (!self::isInsideConfigDir($file, $dir)) {
                continue;
            }

            try {
                $raw = self::load($file);
            } catch (Throwable) {
                continue;
            }

            if (!\is_array($raw)) {
                continue;
            }

            $names = [];

            $canonical = self::normaliseHost(self::scalar($raw['site'] ?? ''));

            if ($canonical !== '') {
                $names[$canonical] = 'site';
            }

            foreach (['aliases', 'hosts'] as $key) {
                foreach (self::stringList($raw[$key] ?? []) as $alias) {
                    $normalised = self::normaliseHost($alias);

                    if ($normalised !== '' && !isset($names[$normalised])) {
                        $names[$normalised] = 'alias';
                    }
                }
            }

            foreach ($hostsToTry as $candidate) {
                if (isset($names[$candidate])) {
                    return ['file' => $file, 'source' => $names[$candidate]];
                }
            }
        }

        return null;
    }

    /**
     * @param  mixed        $value
     * @return list<string>
     */
    private static function stringList(mixed $value): array
    {
        if (\is_string($value)) {
            return trim($value) === '' ? [] : [$value];
        }

        if (!\is_array($value)) {
            return [];
        }

        $result = [];

        /** @var mixed $item */
        foreach ($value as $item) {
            if (\is_string($item) && trim($item) !== '') {
                $result[] = $item;
            }
        }

        return $result;
    }

    private static function scalar(mixed $value): string
    {
        return \is_scalar($value) ? (string) $value : '';
    }
}
