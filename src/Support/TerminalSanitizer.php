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
        $value = preg_replace(
            '/\x1B(?:\[[0-9;?]*[ -\/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\\\)|[@-_])/',
            '[ESC]',
            $value,
        ) ?? $value;

        return preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $value) ?? $value;
    }
}
