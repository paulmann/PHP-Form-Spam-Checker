<?php

declare(strict_types=1);

/**
 * Site configuration for the static-form example.
 *
 * A static index.html cannot render PHP tokens, so the config keeps off the
 * checks that need rendered fields (`time_trap`, the dynamic honeypot and the
 * JS challenge) and uses a fixed hidden honeypot field instead. The file is
 * named after neither host: FormGuard finds it through the canonical `site`
 * and the `aliases` list.
 */

return [
    'site' => 'static.example',
    'aliases' => ['www.static.example'],
    'mode' => 'enforce',            // shadow first in production, then enforce
    'form' => 'feedback',
    'response' => 'auto',           // JSON for fetch requests, HTML otherwise
    // Without JavaScript, answer a blocked form with a redirect instead:
    // 'response' => 'redirect',
    // 'redirect' => ['location' => '/index.html?invalid=1#feedback', 'status' => 303, 'flag' => 'spam'],
    'match' => ['#^/submit\.php$#'],
    'skip' => [],
    'config' => [
        'storage' => [
            'driver' => 'file',
            'path' => sys_get_temp_dir() . '/php-form-spam-checker-static-example/sites/static.example',
        ],
        'log' => [
            'enabled' => true,
            'path' => sys_get_temp_dir() . '/php-form-spam-checker-static-example/log/static.example.jsonl',
            'pii' => false,
        ],
        'rejected' => [
            'enabled' => true,
            'store_payload' => false, // demo: metadata only, no PII on disk
            'path' => sys_get_temp_dir() . '/php-form-spam-checker-static-example/rejected/static.example',
        ],
        // The static page has no signed token: time_trap would only fail.
        'time_trap' => ['enabled' => false],
        'behavioral' => [
            // Dynamic honeypot names rotate hourly and cannot be rendered into a
            // static file; JS challenge has no rendered field either.
            'honeypot' => ['dynamic' => false],
            'js_challenge' => ['enabled' => false],
        ],
        'honeypot' => [
            'enabled' => true,
            'fields' => ['_fs_contact_hp'], // fixed hidden field in index.html; not website (autofill magnet)
            'score' => 100,
        ],
        // Technical hidden fields are not user text. page_url is dropped from
        // the link check only; SQLi/XSS checks intentionally scan every field
        // and ignore fields.exclude (since 2.6.1).
        'fields' => [
            'exclude' => ['_fs_contact_hp', 'consent'],
        ],
        'links' => [
            'enabled' => true,
            'max' => 5,
            'exclude' => ['page_url'],
        ],
        'rate_limit' => [
            'enabled' => true,
            'max' => 8,
            'window' => 900,
        ],
        // Per-field language rules (2.4): free text is checked only when the
        // field is listed explicitly. Turn on for a Russian-language form:
        'language' => [
            'enabled' => false,
            // 'fields' => [
            //     'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
            //     'message' => ['require_cyrillic' => true, 'min_letters' => 10, 'missing_score' => 40],
            // ],
            // 'exclude' => ['email', 'phone', 'topic', 'page_url'],
            // 'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
        ],
        // Note: the demo handler boots FormGuard directly; the WAF runs only
        // through integrations/guard.php, integrations/waf.php or
        // integrations/auto-prepend.php in front of the handler.
        'waf' => [
            'enabled' => true,
            'mode' => 'block',
        ],
    ],
];
