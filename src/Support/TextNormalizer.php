<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

use Normalizer;

/**
 * Text normalisation shared by the checks and the WAF.
 *
 * Untrusted input may contain invalid UTF-8, zero-width/format characters,
 * compatibility forms, HTML entities, URL encoding or JSON escapes. Every
 * pattern check should see the same normalised text so an attacker cannot pick
 * an encoding that a particular check does not decode.
 */
final class TextNormalizer
{
    private const int MAX_VARIANTS = 24;

    /**
     * Common Latin look-alikes mapped to Cyrillic when the text already uses
     * Cyrillic. NFKC unifies compatibility forms but does not unify scripts.
     *
     * @var array<string, string>
     */
    private const CONFUSABLES = [
        'a' => 'а', 'b' => 'в', 'c' => 'с', 'e' => 'е', 'h' => 'н', 'k' => 'к',
        'm' => 'м', 'o' => 'о', 'p' => 'р', 't' => 'т', 'x' => 'х', 'y' => 'у',
    ];

    public static function scrubUtf8(string $value): string
    {
        if (mb_check_encoding($value, 'UTF-8')) {
            return $value;
        }

        return mb_scrub($value, 'UTF-8');
    }

    /**
     * NFKC + removal of Unicode format characters (zero-width, bidi controls)
     * and NUL bytes.
     */
    public static function normalise(string $value): string
    {
        $value = self::scrubUtf8($value);
        $value = str_replace("\0", '', $value);

        if (class_exists('Normalizer')) {
            $normalized = Normalizer::normalize($value, Normalizer::FORM_KC);

            if (\is_string($normalized)) {
                $value = $normalized;
            }
        }

        $value = preg_replace('/\p{Cf}+/u', '', $value) ?? $value;

        return self::scrubUtf8($value);
    }

    /**
     * Normalised, lower-cased text with cross-script look-alikes unified when
     * the input contains Cyrillic.
     */
    public static function normaliseForMatching(string $value): string
    {
        $value = mb_strtolower(self::normalise($value), 'UTF-8');

        if (preg_match('/\p{Cyrillic}/u', $value) === 1) {
            $value = strtr($value, self::CONFUSABLES);
        }

        return $value;
    }

    /**
     * Lower-case text with Latin look-alikes folded to Cyrillic unconditionally,
     * for keyword matching on either side of the comparison.
     */
    public static function foldConfusables(string $value): string
    {
        return strtr(mb_strtolower(self::normalise($value), 'UTF-8'), self::CONFUSABLES);
    }

    /**
     * URL-decoded variants of the text (rawurldecode and urldecode, at most
     * $rounds passes). Length is capped to avoid decode bombs.
     *
     * @return list<string>
     */
    public static function urlVariants(string $text, int $rounds = 2, int $maxBytes = 131072): array
    {
        $text = self::scrubUtf8($text);
        $variants = [$text];
        $current = $text;

        for ($i = 0; $i < max(1, $rounds); $i++) {
            $raw = rawurldecode($current);
            $plain = urldecode($current);

            foreach ([$raw, $plain] as $candidate) {
                $candidate = self::scrubUtf8($candidate);

                if (\strlen($candidate) > $maxBytes) {
                    $candidate = mb_strcut($candidate, 0, $maxBytes);
                }

                if (!\in_array($candidate, $variants, true)) {
                    $variants[] = $candidate;
                }
            }

            $next = \strlen($raw) <= $maxBytes ? $raw : mb_strcut($raw, 0, $maxBytes);

            if ($next === $current || \count($variants) >= self::MAX_VARIANTS) {
                break;
            }

            $current = $next;
        }

        return $variants;
    }

    public static function htmlDecoded(string $text): string
    {
        return html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /**
     * Strings extracted from a JSON document, depth-limited.
     *
     * @return list<string>
     */
    public static function jsonStrings(string $text, int $maxDepth = 8): array
    {
        $text = self::scrubUtf8($text);

        if (str_starts_with($text, "\xEF\xBB\xBF")) {
            $text = substr($text, 3);
        }

        $text = trim($text);

        if ($text === '' || ($text[0] !== '{' && $text[0] !== '[')) {
            return [];
        }

        $decoded = json_decode($text, true, 64);

        if (!\is_array($decoded)) {
            return [];
        }

        $strings = [];
        self::collectStrings($decoded, $strings, 0, $maxDepth);

        return $strings;
    }

    /**
     * Original, URL-decoded, HTML-entity-decoded and JSON-extracted variants.
     *
     * @return list<string>
     */
    public static function decodeVariants(string $text, int $maxBytes = 131072): array
    {
        $variants = self::urlVariants($text, 2, $maxBytes);

        foreach ($variants as $variant) {
            if (\count($variants) >= self::MAX_VARIANTS) {
                return $variants;
            }

            $html = self::htmlDecoded($variant);

            if ($html !== $variant && \strlen($html) <= $maxBytes && !\in_array($html, $variants, true)) {
                $variants[] = $html;
            }
        }

        $jsonSources = $variants;

        foreach ($jsonSources as $jsonSource) {
            if (\count($variants) >= self::MAX_VARIANTS) {
                return $variants;
            }

            foreach (self::jsonStrings($jsonSource) as $jsonString) {
                foreach (self::urlVariants($jsonString, 2, $maxBytes) as $variant) {
                    if (\strlen($variant) <= $maxBytes && !\in_array($variant, $variants, true)) {
                        $variants[] = $variant;

                        if (\count($variants) >= self::MAX_VARIANTS) {
                            return $variants;
                        }
                    }
                }

                $html = self::htmlDecoded($jsonString);

                if ($html !== $jsonString && \strlen($html) <= $maxBytes && !\in_array($html, $variants, true)) {
                    $variants[] = $html;

                    if (\count($variants) >= self::MAX_VARIANTS) {
                        return $variants;
                    }
                }
            }
        }

        return \array_slice($variants, 0, self::MAX_VARIANTS);
    }

    /**
     * True when the last preg_* call failed because of a backtrack/UTF-8/
     * internal error. Callers should treat this as suspicious, not clean.
     */
    public static function pregFailed(): bool
    {
        return \in_array(preg_last_error(), [
            PREG_BACKTRACK_LIMIT_ERROR,
            PREG_BAD_UTF8_ERROR,
            PREG_BAD_UTF8_OFFSET_ERROR,
            PREG_INTERNAL_ERROR,
            PREG_RECURSION_LIMIT_ERROR,
        ], true);
    }

    /**
     * @param array<mixed> $value
     * @param list<string> $strings
     */
    private static function collectStrings(array $value, array &$strings, int $depth, int $maxDepth): void
    {
        if ($depth > $maxDepth) {
            return;
        }

        /** @var mixed $item */
        foreach ($value as $item) {
            if (\is_string($item)) {
                if ($item !== '') {
                    $strings[] = $item;
                }
                continue;
            }

            if (\is_array($item)) {
                self::collectStrings($item, $strings, $depth + 1, $maxDepth);
            }
        }
    }
}
