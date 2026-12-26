<?php

declare(strict_types=1);

/**
 * Form handler for the static-form example (examples/static-form/index.html).
 *
 * Run the demo from the repository root:
 *
 *     php -S 127.0.0.1:8080 -t examples/static-form
 *
 * The guard is booted with this directory as its config directory and the site
 * name `static.example`; site-config.php has no matching file name and is found
 * through the canonical `site` / `aliases` (2.4 host aliases). A blocked
 * submission is answered by the guard (JSON for the fetch request with
 * X-Requested-With: XMLHttpRequest, the HTML page for a plain form post) and
 * the script exits before the application code below runs.
 */

use FormSpamChecker\Integration\FormGuard;

require dirname(__DIR__, 2) . '/autoload.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');

    exit('Method Not Allowed');
}

$guard = FormGuard::boot('static.example', __DIR__);
$guard->run();

// A clean submission reaches the application.
$name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
$email = is_string($_POST['email'] ?? null) ? trim($_POST['email']) : '';

if ($name === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    http_response_code(422);
    header('Content-Type: application/json; charset=utf-8');
    $body = json_encode(
        ['ok' => false, 'message' => 'Проверьте имя и e-mail.'],
        JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE,
    );

    exit($body === false ? '{"ok":false,"message":"Ошибка кодирования ответа."}' : $body);
}

header('Content-Type: application/json; charset=utf-8');
$body = json_encode([
    'ok' => true,
    'message' => 'Спасибо, ' . $name . '! Заявка принята (в демо письмо не отправляется).',
], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);

echo $body === false ? '{"ok":false,"message":"Ошибка кодирования ответа."}' : $body;
