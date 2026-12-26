<?php

declare(strict_types=1);

/**
 * HTTP entry point for the spam checker bridge.
 *
 * The application it protects must stay in its own process: this endpoint is a
 * stateless service that answers "clean / suspicious / spam" for one payload.
 * It is safe to expose on an internal interface or to call from Node, Go or
 * Python over localhost.
 */

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

try {
    require dirname(__DIR__) . '/autoload.php';

    FormSpamChecker\Http\CheckEndpoint::fromEnvironment()->handle();
} catch (Throwable $exception) {
    error_log('[spam-checker] endpoint bootstrap failed: ' . $exception->getMessage());

    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
    }

    echo json_encode([
        'status' => 'error',
        'score' => 0,
        'reasons' => ['endpoint bootstrap failed'],
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . PHP_EOL;
}
