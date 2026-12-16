<?php

declare(strict_types=1);

namespace FormSpamChecker\Integration;

use RuntimeException;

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
     * @var array<string, array{mtime: int, data: mixed}>
     */
    private static array $cache = [];

    /**
     * Locate the configuration file for a host.
     *
     * @return array{file: string, source: string, raw: mixed}|null null when
     *                                                              neither a site file nor default.php exists
     */
    public static function locate(string $site, string $configDir): ?array
    {
        $dir = rtrim($configDir, '/\\');
        $host = self::normaliseHost($site);

        // Explicit <host>.php first (exact name, then the historical slug that
        // drops a leading www. — www.example.ru finds example.ru.php).
        foreach (array_values(array_unique([$host, self::slug($host)])) as $name) {
            $direct = $dir . DIRECTORY_SEPARATOR . $name . '.php';

            if (is_file($direct)) {
                return ['file' => $direct, 'source' => 'direct', 'raw' => self::load($direct)];
            }
        }

        $alias = self::findByAlias($host, $dir);

        if ($alias !== null) {
            return ['file' => $alias['file'], 'source' => $alias['source'], 'raw' => self::load($alias['file'])];
        }

        $default = $dir . DIRECTORY_SEPARATOR . 'default.php';

        if (is_file($default)) {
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
        $mtime = @filemtime($file);

        if ($mtime === false) {
            throw new RuntimeException('configuration file is not readable');
        }

        $cached = self::$cache[$file] ?? null;

        if (\is_array($cached) && $cached['mtime'] === $mtime) {
            return $cached['data'];
        }

        /** @psalm-suppress UnresolvableInclude */
        $data = require $file;

        self::$cache[$file] = ['mtime' => $mtime, 'data' => $data];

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
        $slug = preg_replace('/[^a-z0-9._-]+/', '_', $site);

        return $slug !== null && $slug !== '' ? $slug : 'default';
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

            try {
                $raw = self::load($file);
            } catch (RuntimeException) {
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
