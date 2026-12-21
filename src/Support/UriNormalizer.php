<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

/**
 * Canonical URI form for skip/match evaluation.
 *
 * Percent-encoding, dot segments and repeated slashes must not hide a path from
 * the WAF or make a skip rule apply to a different path than the application
 * sees after its own normalisation.
 */
final class UriNormalizer
{
    public static function normalize(string $uri): string
    {
        $fragment = '';

        if (($hash = strpos($uri, '#')) !== false) {
            $fragment = substr($uri, $hash);
            $uri = substr($uri, 0, $hash);
        }

        $query = '';

        if (($question = strpos($uri, '?')) !== false) {
            $query = substr($uri, $question);
            $uri = substr($uri, 0, $question);
        }

        $path = $uri;

        for ($i = 0; $i < 3; $i++) {
            $decoded = rawurldecode($path);

            if ($decoded === $path) {
                break;
            }

            $path = $decoded;
        }

        $path = str_replace('\\', '/', $path);
        $trailing = str_ends_with($path, '/');
        $segments = explode('/', $path);
        $stack = [];

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }

            if ($segment === '..') {
                array_pop($stack);
                continue;
            }

            $stack[] = $segment;
        }

        $normalized = '/' . implode('/', $stack);

        if ($trailing && $normalized !== '/') {
            $normalized .= '/';
        }

        return $normalized . $query . $fragment;
    }

    /**
     * @return list<string>
     */
    public static function variants(string $uri): array
    {
        $normalized = self::normalize($uri);
        $variants = [$uri];

        if ($normalized !== $uri) {
            $variants[] = $normalized;
        }

        return $variants;
    }
}
