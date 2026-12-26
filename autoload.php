<?php

declare(strict_types=1);

/**
 * Autoloader that works with and without Composer.
 *
 * The deployed checker is often copied as plain files (e.g. consumed by a
 * non-PHP back end through the CLI bridge), so it must not require `vendor/`.
 * PSR-4 mapping is identical to composer.json.
 */

spl_autoload_register(static function (string $class): void {
    $prefix = 'FormSpamChecker\\';

    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));

    // Only valid PSR-4 class names may reach the filesystem.
    if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*(?:\\\\[A-Za-z_][A-Za-z0-9_]*)*$/', $relative) !== 1) {
        return;
    }

    $file = __DIR__ . '/src/' . str_replace('\\', '/', $relative) . '.php';

    if (is_file($file)) {
        require $file;
    }
});

$vendor = __DIR__ . '/vendor/autoload.php';

if (is_file($vendor)) {
    require $vendor;
}
