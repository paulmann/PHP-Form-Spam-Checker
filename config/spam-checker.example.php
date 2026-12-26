<?php

declare(strict_types=1);

/**
 * Example configuration — copy to config/spam-checker.php and edit.
 *
 * Every value is optional: the library ships safe defaults (see
 * FormSpamChecker\Config::defaults()). This file is a practical starting point,
 * so some values (storage paths, forms, keyword list) are examples that differ
 * from the library defaults.
 */

return [
    // Overall verdict thresholds: the capped sum of check scores.
    'thresholds' => [
        'suspicious' => 30,
        'spam' => 60,
    ],

    // Client IP resolution. Proxy headers (X-Forwarded-For, X-Real-IP,
    // CF-Connecting-IP) are ignored unless REMOTE_ADDR is a trusted proxy.
    // Empty list = safe default (REMOTE_ADDR is always the client).
    'ip' => [
        'trusted_proxies' => [],
        // 'trusted_proxies' => ['127.0.0.1', '10.0.0.0/8'], // local nginx / private proxy
    ],

    // Signed time trap. REQUIRED for the FormProtector->fields() helper.
    'time_trap' => [
        'enabled' => true,
        // Generate a 64-character secret with bin2hex(random_bytes(32)) and keep
        // it in the environment, never in the repository. Shorter than 16
        // characters is a configuration error; shorter than 32 logs a warning.
        'secret' => getenv('SPAM_CHECKER_SECRET') ?: '',
        'min_seconds' => 2,
        'max_seconds' => 604800, // 7 days: cached pages stay usable
    ],

    // Durable rate limiting per IP + form.
    'rate_limit' => [
        'enabled' => true,
        'max' => 8,
        'window' => 900,
    ],

    // Keyword scoring. `words` replaces the built-in dictionary as a whole
    // (lists are not merged), so list every word you want active or omit it
    // to keep the built-in defaults.
    'keywords' => [
        'enabled' => true,
        // 'words' => ['казино', 'ставки на спорт', 'bitcoin', 'casino'],
    ],

    'links' => [
        'enabled' => true,
        'max' => 2,
    ],

    'email' => [
        'enabled' => true,
        // Reject throwaway mailboxes before a human ever sees the lead.
        'disposable_score' => 70,
        'disposable_domains' => [],
    ],

    // Language heuristics: mixed-script scoring and the Cyrillic requirement.
    // Both are disabled by default and are opt-in per site.
    'language' => [
        'enabled' => false,
        'require_cyrillic' => false,
        // Legacy list form: Russian-language form — require a Cyrillic letter
        // in name-like fields. 60 makes a Latin-only name alone reach the spam
        // threshold; 40 keeps it at "suspicious". Leave the section disabled
        // unless the site needs it.
        // 'missing_score' => 60,
        //
        // Per-field form (2.4+): any field, free text included, gets its own
        // rule; missing keys fall back to the global language.* settings.
        // Fields listed in `exclude` (and in the global `fields.exclude`) are
        // never inspected by either signal. Field names ignore case and separators.
        // 'fields' => [
        //     'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
        //     'message' => [
        //         'require_cyrillic' => true,
        //         'min_letters' => 10,
        //         'missing_score' => 40,
        //         // 'min_cyrillic_ratio' => 0.15, // Cyrillic letters / all letters in the field
        //     ],
        // ],
        // 'exclude' => ['email', 'phone', 'topic', 'page_url'],
        // // Mixed-script words ("Пpивет"): empty `fields` = every non-excluded field.
        // 'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
    ],

    // File storage: the default works on shared hosting without Redis.
    'storage' => [
        'driver' => 'file',
        'path' => dirname(__DIR__) . '/var/storage',
    ],

    // Verdict log: one JSON line per submission (PII off by default).
    'log' => [
        'enabled' => true,
        'path' => dirname(__DIR__) . '/var/log/verdicts.jsonl',
        'pii' => false,
    ],

    // HTTP bridge (public/check.php). The key is REQUIRED by default: without it
    // the endpoint answers 503. Send it in the X-Spam-Checker-Key header.
    // Generate 64 hex chars with bin2hex(random_bytes(32)); shorter than 32
    // characters logs a warning. require_key=false is for trusted local use only.
    'endpoint' => [
        'key' => getenv('SPAM_CHECKER_KEY') ?: '',
        'require_key' => true,
        'max_body_bytes' => 65536,
        'max_fields' => 100,
        'rate_limit' => ['enabled' => true, 'max' => 30, 'window' => 60],
    ],

    // Per-form overrides. A form id is passed to SpamChecker::check().
    'forms' => [
        'register' => [
            'rate_limit' => ['max' => 3, 'window' => 900],
            'links' => ['max' => 0],
        ],
        'contact' => [
            'time_trap' => ['enabled' => false],
        ],
    ],
];
