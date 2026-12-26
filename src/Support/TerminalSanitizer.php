<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

/**
 * Terminal-safe text for operator-facing CLI output.
 *
 * Attackers control field names, values and reflected response bodies. ESC
 * sequences (OSC 52 clipboard writes, title changes) and other C0 controls are
 * neutralised; newlines and tabs are kept so multi-line blocks remain readable.
 */
final class TerminalSanitizer
{
    public static function sanitize(string $value): string
    {
        $value = TextNormalizer::scrubUtf8($value);

        $escaped = preg_replace(
            '/\x1B(?:\[[0-9;?]*[ -\/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\\\)|[@-_])'
            . '|\x{009B}[0-9;?]*[ -\/]*[@-~]|\x{009D}[^\x07\x{009C}]*(?:\x07|\x{009C})/u',
            '[ESC]',
            $value,
        );

        if ($escaped === null) {
            return self::fallback($value);
        }

        $stripped = preg_replace('/[\x00-\x08\x0B-\x1F\x7F\x{0080}-\x{009F}]/u', '', $escaped);

        return $stripped ?? self::fallback($escaped);
    }

    /**
     * Guaranteed-safe fallback when PCRE fails: drop ESC and C0 controls.
     */
    private static function fallback(string $value): string
    {
        $control = ["\x1B", "\x7F"];

        for ($code = 0; $code <= 0x1F; $code++) {
            if ($code !== 0x09 && $code !== 0x0A) {
                $control[] = \chr($code);
            }
        }

        return str_replace($control, '', $value);
    }
}
