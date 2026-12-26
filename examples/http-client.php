<?php

declare(strict_types=1);

/**
 * In-process example of the HTTP bridge's JSON contract.
 *
 * This calls CheckEndpoint::process() directly, which is the same JSON
 * contract served by public/check.php. A separate HTTP client POSTs the same
 * JSON body to public/check.php with the X-Spam-Checker-Key header.
 */

use FormSpamChecker\Config;
use FormSpamChecker\Http\CheckEndpoint;

require dirname(__DIR__) . '/autoload.php';

// Server side, for illustration: the endpoint is usually deployed separately.
$config = Config::fromArray(['endpoint' => ['key' => 'example-shared-key']]);
$endpoint = new CheckEndpoint($config);

$payload = [
    'form' => 'contact',
    'fields' => [
        'name' => 'Иван Петров',
        'email' => 'ivan@example.com',
        'message' => 'Прошу перезвонить по поводу поверки прибора.',
    ],
    'context' => [
        'userAgent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0',
        'page' => '/contacts/',
    ],
];

// The peer address comes from the transport, not from the submitted payload.
$server = ['REMOTE_ADDR' => '203.0.113.10'];
$verdict = $endpoint->process($payload, $server);
$json = json_encode(
    $verdict,
    JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE,
);
echo $json === false ? '{"status":"error","error":"result encoding failed"}' : $json, PHP_EOL;
