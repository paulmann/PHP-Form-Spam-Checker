<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

/**
 * Strength guidance for shared secrets and API keys.
 *
 * 16 characters is the hard minimum the token code accepts (anything shorter
 * is a configuration error). Since 2.6.0 anything shorter than 32 characters
 * gets a warning in `bin/spam-doctor` and a one-time line in `error_log()`, and
 * the example placeholder is called out explicitly. The recommended way to
 * generate a secret is 32 random bytes rendered as 64 hex characters:
 * `bin2hex(random_bytes(32))`.
 */
final class SecretStrength
{
    public const int RECOMMENDED_LENGTH = 32;

    /**
     * @var array<string, true>
     */
    private static array $logged = [];

    /**
     * True for the example values shipped in documentation and config examples.
     */
    public static function isPlaceholder(string $secret): bool
    {
        $upper = strtoupper($secret);

        return str_contains($upper, 'CHANGE-ME')
            || str_contains($upper, 'DEMO-SECRET')
            || str_contains($upper, 'YOUR-SECRET')
            || str_contains($upper, 'YOUR_SECRET');
    }

    /**
     * Human-readable warning for a weak secret, or null when it is strong.
     */
    public static function warning(string $name, string $secret): ?string
    {
        $length = mb_strlen($secret, 'UTF-8');

        if ($length === 0) {
            return null;
        }

        if (str_contains(strtoupper($secret), 'CHANGE-ME')) {
            return \sprintf(
                '%s still contains the example placeholder CHANGE-ME; generate a 64-character secret with bin2hex(random_bytes(32))',
                $name,
            );
        }

        if (self::isPlaceholder($secret)) {
            return \sprintf(
                '%s still contains an example placeholder; generate a 64-character secret with bin2hex(random_bytes(32))',
                $name,
            );
        }

        if ($length < self::RECOMMENDED_LENGTH) {
            return \sprintf(
                '%s is shorter than %d characters; generate a 64-character secret with bin2hex(random_bytes(32))',
                $name,
                self::RECOMMENDED_LENGTH,
            );
        }

        return null;
    }

    /**
     * Log the warning once per process for the given secret name.
     */
    public static function warnOnce(string $name, string $secret): void
    {
        $warning = self::warning($name, $secret);

        if ($warning === null || isset(self::$logged[$name])) {
            return;
        }

        self::$logged[$name] = true;
        error_log('[spam-checker] ' . $warning);
    }
}
