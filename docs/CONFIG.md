# Configuration reference

`FormSpamChecker\Config` accepts a PHP array (returned from a file), a JSON
document or an array passed to `Config::fromArray()`. Every key is optional; the
defaults below are the values used by the standard pipeline. Unknown keys are
preserved and ignored, which keeps configuration forward-compatible across
upgrades.

## Contents

- [Accessing configuration in code](#accessing-configuration-in-code)
- [Full default tree](#full-default-tree)
- [Keys read by modules but absent from the default tree](#keys-read-by-modules-but-absent-from-the-default-tree)
- [Per-form overrides](#per-form-overrides)
- [Environment variables](#environment-variables)
- [Storage and cache paths](#storage-and-cache-paths)
- [Field exclusions](#field-exclusions)
- [Field selection for text checks](#field-selection-for-text-checks)
- [Logging](#logging)
- [Shared-guard site configuration](#shared-guard-site-configuration)
- [Fail2Ban and auto-ban (2.1)](#fail2ban-and-auto-ban-21)
- [Language rules (`language.*`)](#language-rules-language)
- [Honeypot, traps and autofill (2.5.0)](#honeypot-traps-and-autofill-250)
- [Client IP and trusted proxies (2.6.0, hardened in 2.6.1)](#client-ip-and-trusted-proxies-260-hardened-in-261)
- [HTTP endpoint security (2.6.0)](#http-endpoint-security-260)
- [Security defaults (2.6.1)](#security-defaults-261)
- [Registry of rejected forms (2.2)](#registry-of-rejected-forms-22)

## Accessing configuration in code

```php
$config = Config::fromFile(__DIR__ . '/config/spam-checker.php');

$config->int('rate_limit.max');        // 8
$config->bool('waf.enabled');          // false
$config->float('abuseipdb.threshold'); // 90.0
$config->string('behavioral.honeypot.secret');
$config->array('dnsbl.zones');
$config->get('forms.register');        // raw subtree

$register = $config->form('register'); // global tree + forms.register overrides
$config->toArray();                    // merged tree
```

`Config::fromFile()` also accepts a **shared-guard site configuration**: when
the array has a `config` key together with `site`, `mode`, `match` or `skip`,
that inner `config` array is used. The CLI bridges, the HTTP endpoint and both
guards therefore read the same file.

## Full default tree

```php
[
    // ---------------------------------------------------------------- verdict
    'thresholds' => [
        'suspicious' => 30,    // capped score sum at which the verdict is "suspicious"
        'spam' => 60,          // ... and "spam"; any hard SPAM check wins regardless
    ],

    // --------------------------------------------------------------- client IP
    // Proxy headers are ignored unless REMOTE_ADDR is a trusted proxy.
    'ip' => [
        'trusted_proxies' => [],   // IPs / CIDR ranges; empty = REMOTE_ADDR is the client
        'xff_position' => 'rightmost', // rightmost untrusted XFF hop (2.6.1); leftmost = legacy
    ],

    // ------------------------------------------------------------------ input
    'fields' => [
        'max_length' => 5000,  // kept for compatibility; see length.max
        'exclude' => [],       // extra field names excluded from text heuristics (not SQL/XSS, 2.6.1)
        'array_penalty' => 10,      // score when a field is an array (2.6.1)
        'oversized_penalty' => 30,  // score for a request body above the 8 MiB guard budget (2.6.1)
    ],

    // ------------------------------------------------------------ behavioural
    'honeypot' => [            // static fallback + legacy traps; see Honeypot below
        'enabled' => true,
        // Rendered in static mode and checked always. `website` moved to
        // `traps` in 2.5.0: browsers and password managers autofill that name.
        'fields' => ['_fs_hp'],
        // Legacy server-only traps: checked when a bot posts them, never rendered.
        'traps' => ['website'],
        'score' => 100,
        // Ignore a filled honeypot whose value duplicates a real field's value
        // (autofilled e-mail) instead of returning hard spam.
        'autofill_guard' => true,
    ],
    'time_trap' => [
        'enabled' => false,          // opt-in: requires a rendered secret
        'field' => '_fs_ts',
        'secret' => '',              // >= 16 chars, required when enabled
        'min_seconds' => 2,
        'max_seconds' => 604800,     // 7 days: cached pages remain usable
        'require_token' => true,
        'suspicious_score' => 30,    // missing / expired token
        'spam_score' => 80,          // forged token / too fast
    ],
    'behavioral' => [
        'honeypot' => [
            'dynamic' => true,       // HMAC-derived field name, rotates hourly
            'field_prefix' => '_hp_',
            'secret' => '',          // >= 16 chars; falls back to time_trap.secret
            'missing_score' => 10,   // dynamic mode: neither field posted
            // 'static' => [],       // optional: override the static list
        ],
        'js_challenge' => [
            'enabled' => false,
            'field' => '_js',        // token lives in "<field>_token"
            'secret' => '',          // >= 16 chars; falls back to time_trap.secret
            'missing_score' => 15,   // never a hard SPAM
            'min_ms' => 0,           // reserved
            'max_age' => 86400,      // token lifetime
        ],
    ],

    // ---------------------------------------------------------------- content
    'user_agent' => [
        'enabled' => true,
        'allow_empty' => false,
        'extra_blocklist' => [],
        'empty_score' => 40,
        'blocked_score' => 100,
    ],
    'rate_limit' => [
        'enabled' => true,
        'max' => 8,
        'window' => 900,             // seconds
        'per_form' => false,         // 2.6.1: per-IP by default; true = per-form legacy buckets
        'score' => 100,
    ],
    'keywords' => [
        'enabled' => true,
        'words' => [/* RU + EN starter list */],
        'patterns' => [],            // raw PCRE, applied to the normalised text
        'per_hit' => 12,
        'max_score' => 90,
        'scan_fields' => [],         // legacy include-only list, empty = all fields
        'fields' => [],              // list or {include, exclude}; see Field selection
        'exclude' => [],
    ],
    'links' => [
        'enabled' => true,
        'max' => 2,
        'score_per_extra' => 15,
        'shortener_score' => 35,
        'shorteners' => [/* bit.ly, tinyurl.com, ... */],
        'obfuscated_score' => 25,
        'fields' => [],              // list or {include, exclude}
        'exclude' => [],             // e.g. ['page_url'] — this check only
    ],
    'sql_injection' => [
        'enabled' => true,
        'spam_score' => 100,
        'suspicious_score' => 40,
        'exclude' => [],             // explicit opt-in only; fields.exclude does NOT apply (2.6.1)
    ],
    'xss' => [
        'enabled' => true,
        'spam_score' => 100,
        'suspicious_score' => 45,
        'exclude' => [],             // explicit opt-in only; fields.exclude does NOT apply (2.6.1)
    ],
    'email' => [
        'enabled' => true,
        'fields' => ['email', 'personalEmail', 'e-mail', 'mail'],
        'invalid_score' => 40,
        'disposable_score' => 70,
        'disposable_domains' => [],  // extra domains, suffix match
    ],
    'length' => [
        'enabled' => true,
        'max' => 5000,
        'score' => 30,
        'hard_max' => 20000,
        'hard_score' => 100,
        'fields' => [],              // list or {include, exclude}
        'exclude' => [],
    ],
    'repetition' => [
        'enabled' => true,
        'min_run' => 12,
        'min_word_repeats' => 4,
        'score' => 25,
        'max_score' => 60,
        'fields' => [],              // list or {include, exclude}
        'exclude' => [],
    ],
    'language' => [
        'enabled' => false,
        'mixed_script_score' => 20,
        'max_score' => 40,           // cap for the mixed-script contribution
        'require_cyrillic' => false,
        'missing_score' => 40,
        'min_letters' => 2,
        // Legacy list of fields governed by the global require_cyrillic /
        // min_letters / missing_score. Replace with a map field => rules
        // (see "Language rules" below) to give fields their own rules.
        'fields' => [
            'name', 'fio', 'fullname', 'full_name', 'firstname', 'first_name',
            'lastname', 'last_name', 'surname', 'secondname', 'second_name',
            'middlename', 'middle_name', 'family', 'givenname', 'given_name',
            'имя', 'фамилия', 'фио',
        ],
        'exclude' => [],             // never inspected by the language check
        'mixed_script' => [
            'enabled' => true,       // empty fields = every non-excluded field
            'fields' => [],
            'exclude' => [],
        ],
    ],

    // --------------------------------------------------------------- pipeline
    'pipeline' => [
        'stop_on_spam' => true,      // first hard SPAM stops the run (saves quota)
    ],

    // --------------------------------------------------- network / reputation
    'http' => [
        'timeout' => 2.0,
        'user_agent' => 'PHP-Form-Spam-Checker/2.0',
    ],
    'cache' => [
        'driver' => 'file',          // file | memory (a.k.a. array) | none (a.k.a. null)
        'path' => '',                // default: storage.path + /cache
    ],
    'abuseipdb' => [
        'enabled' => false,
        'api_key' => '',             // read from the environment in your config
        'threshold' => 90,           // abuseConfidenceScore at which it is hard spam
        'cache_ttl' => 21600,        // 6 h
        'timeout' => 2.0,
        'max_age_days' => 30,        // AbuseIPDB maxAgeInDays
        'fail_open' => true,         // true: lookup failure = UNCERTAIN; false: ERROR
        'circuit_breaker' => [
            'failures' => 3,         // consecutive transport/5xx failures
            'cooldown' => 300,       // seconds the breaker stays open
        ],
    ],
    'dnsbl' => [
        'enabled' => false,
        'zones' => ['zen.spamhaus.org', 'bl.spamcop.net'],
        'cache_ttl' => 3600,
        'timeout' => 2,
        'hit_score' => 100,          // listing = hard SPAM with this score
    ],
    'spf' => [
        'enabled' => false,
        'fields' => ['email', 'personalEmail'],
        'missing_score' => 10,       // no usable SPF policy
        'lookup_limit' => 10,        // RFC 7208 DNS lookup budget
        'dns_ttl' => 3600,
    ],
    'dmarc' => [
        'enabled' => false,
        'fields' => ['email', 'personalEmail'],
        'missing_score' => 10,       // no/!invalid DMARC record
        'weak_policy_score' => 5,    // p=none
        'dns_ttl' => 3600,
    ],
    'dkim' => [
        'enabled' => false,          // planned in this release: no checker yet
        'required' => false,
    ],

    // ---------------------------------------------------------------- bayesian
    'bayes' => [
        'enabled' => false,
        'storage_path' => '',        // default: storage.path + /bayes
        'threshold' => 0.92,         // spam probability that scores
        'min_documents' => 20,       // below this the model abstains
        'score_scale' => 100,        // score = round(probability * scale)
        // 'hard' => false,          // true: a match is a hard SPAM (default false)
    ],

    // --------------------------------------------------------------------- waf
    'waf' => [
        'enabled' => false,
        'mode' => 'monitor',         // off | monitor | block
        'block_status' => 403,
        'max_body_bytes' => 1048576, // body read cap (php://input)
        // 'response' => 'auto',      // auto | json | html | silent
        // 'thresholds' => ['block' => 60, 'suspicious' => 30],
        'rules' => [
            'sql_injection' => true,
            'xss' => true,
            'path_traversal' => true,
            'command_injection' => true,
            'scanner' => true,
            'header_injection' => true,
            'protocol' => true,
            'ip_reputation' => false,   // needs an injected reputation check
            'rate_limit' => false,      // needs injected storage
        ],
    ],

    // ----------------------------------------------------------------- output
    'log' => [
        'enabled' => false,
        'path' => '',
        'pii' => false,
        'sample_fields' => true,
    ],
    'storage' => [
        'driver' => 'file',          // file | memory
        'path' => '',                // default: sys_get_temp_dir()/php-form-spam-checker
    ],
    'rejected' => [
        'enabled' => true,           // keep every blocked submission (fail-open)
        'store_payload' => true,     // false: metadata + verdict only, no replay
        'path' => '',                // default: <var>/rejected/<site>
        'retention_days' => 30,      // 0 disables the TTL
        'max_records_per_site' => 2000,  // oldest pruned first
        'max_bytes_per_record' => 262144,
        'store_files' => false,      // copy uploads (needed for a multipart replay)
        'capture_suspicious' => false,   // also keep "suspicious" (never blocked)
        'store_headers_secrets' => false,// keep Cookie/Authorization (never replayed)
        'allowed_hosts' => [],       // 2.6.1: canonical replay hosts; empty = configured site
    ],
    'endpoint' => [
        'key' => '',                 // shared key (X-Spam-Checker-Key); 64 hex from random_bytes(32)
        'require_key' => true,       // fail closed: no key -> 503 (set false only for local dev)
        'max_body_bytes' => 65536,   // 64 KiB
        'max_fields' => 100,
        'trust_client_ip' => false,  // 2.6.1: ignore context.ip from JSON unless enabled
        'trust_client_time' => false,// 2.6.1: ignore context.now from JSON unless enabled
        'rate_limit' => [
            'enabled' => true,
            'max' => 30,             // requests per window per client IP, checked before the key
            'window' => 60,          // seconds; 429 + Retry-After when exceeded
        ],
    ],

    // --------------------------------------------------------------- per form
    'forms' => [
        // 'register' => ['rate_limit' => ['max' => 3]],
    ],
]
```

## Keys read by modules but absent from the default tree

These are supported without being materialised by `Config::defaults()`; set
them explicitly when you need them:

| Key | Read by | Default in code |
|---|---|---|
| `waf.response` | `WafGuard` | `auto` |
| `waf.thresholds.block` | `Waf` | 60 |
| `waf.thresholds.suspicious` | `Waf` | 30 |
| `waf.rules.<name>` as an array | `AbstractRule` | per-rule (`enabled`, `severity`, `hard`, `patterns`, `extra_patterns`, `allowlist`, …) |
| `behavioral.honeypot.static` | `Honeypot` | fallback to `honeypot.fields` |
| `behavioral.js_challenge.max_age` | `JsChallenge` | 86400 |
| `bayes.hard` | `BayesCheck` | `false` |

## Per-form overrides

`forms.<id>` is merged on top of the global tree by `Config::form($id)`. The
merge is recursive; **lists replace** the global value instead of being
appended, so a form that redefines `links.shorteners` gets exactly its list.

```php
'forms' => [
    'register' => [
        'rate_limit' => ['max' => 3, 'window' => 900],
        'links' => ['max' => 0],
        'behavioral' => ['js_challenge' => ['enabled' => true]],
    ],
    'contact' => [
        'time_trap' => ['enabled' => false],
        'abuseipdb' => ['threshold' => 95],
    ],
],
```

The form id is passed to `SpamChecker::check()`, `FormProtector::verify()`,
`FormGuard` (`'form' => 'contact'` in the site config) and the CLI
(`--form=register`). Network checks honour per-form overrides too, so a busy
API form can raise `abuseipdb.threshold` or disable `dnsbl` without touching the
rest.

## Environment variables

| Variable | Where it is used |
|---|---|
| `SPAM_CHECKER_CONFIG` | default config path for `bin/spam-check`, `bin/waf-check`, `bin/spam-train` and `CheckEndpoint::fromEnvironment()` (i.e. `public/check.php`) |
| `SPAM_CHECKER_SECRET` | convention used by the shipped example config for `time_trap.secret` / `behavioral.*.secret` |
| `SPAM_CHECKER_KEY` | convention used by the shipped example config for `endpoint.key` |
| `ABUSEIPDB_KEY` | convention used by `examples/abuseipdb.php` for `abuseipdb.api_key` |
| `PHP_BIN` | `deploy/install-shared.sh` (default `/opt/php85/bin/php`) |
| `SPAM_PHP`, `SPAM_CONFIG` | `examples/node/bridge.mjs` |

`.env` files are not loaded by the library: export the variables in the
PHP-FPM pool (`env[ABUSEIPDB_KEY] = …`) or read them in your own bootstrap
before constructing `Config`.

## Storage and cache paths

| Path | Derived from | Contains |
|---|---|---|
| counters | `storage.path` (default `sys_get_temp_dir()/php-form-spam-checker`) | rate-limit counters, WAF rate-limit counters (`waf/` subdirectory in the shared guard) |
| cache | `cache.path` (default `storage.path/cache`) | AbuseIPDB responses, circuit-breaker state, DNS answers, Bayesian model document |
| Bayesian model | `bayes.storage_path` (default `storage.path/bayes`) | namespace for the model; the model itself is stored in the cache |
| verdict log | `log.path` | append-only JSONL |
| per-site state (shared guard) | `var/sites/<site>/` | counters and, in the guard, `var/log/<site>.jsonl` |

Cache drivers: `file` (default, works on shared hosting), `memory`/`array`
(per-process, tests), `none`/`null` (disables caching — every network lookup
goes out). Storage drivers: `file` (flock-protected JSON files) and `memory`.

## Field exclusions

These fields are excluded from the **text heuristics** (`keywords`, `links`,
`length`, `repetition`, `language`): `website`, `_fs_hp`, `_fs_ts`, `consent`,
`promo`, `tariff`, `device`, `devices`, `users`, `term`, `model`, `serial`,
`verification`, `verificationUntil`. Add project-specific names with
`fields.exclude`.

Since 2.6.1 the security checks (`sql_injection`, `xss`) **ignore
`fields.exclude`** and inspect every field — including `website`, `consent`,
`model` and `users`. Use the explicit `sql_injection.exclude` / `xss.exclude`
lists (both default to `[]`) to drop a field from a security check; they are
opt-in because the default exclusion list is public knowledge and was used to
bypass signature detection.

Dynamic honeypot names (`_hp_<hash>`) and JS challenge fields (`_js`,
`_js_token`) are excluded automatically by the checks that need it; the
`BayesCheck` also strips them from the classified text.

## Field selection for text checks

The text checks `keywords`, `links`, `length` and `repetition` (and the language
rules, see below) accept the same selector:

```php
'links' => [
    'max' => 2,
    // list = include only these fields
    'fields' => ['message', 'comment'],
    // or a map: include + exclude
    // 'fields' => ['include' => ['message'], 'exclude' => ['page_url']],
    'exclude' => ['page_url'],   // dropped from this check only
],
```

- `fields` as a list (or a single name) limits the check to those fields; a map
  `{include, exclude}` does both. An empty list means every field.
- `exclude` drops fields from that check only; the global `fields.exclude`
  always wins, so a globally excluded field is never inspected.
- Field names are compared ignoring case and separators: `page_url` and
  `pageUrl` are the same field.
- `keywords.scan_fields` is still honoured as the legacy include-only list and
  is used when `keywords.fields` gives no include list.
- Security checks (`xss`, `sql_injection`) ignore these selectors and scan
  **every** field; `fields.exclude` does not apply (2.6.1). Use
  `sql_injection.exclude` / `xss.exclude` for an explicit exception.

## Logging

`log.enabled` + `log.path` appends one JSON line per checked submission. By
default the IP is stored as a stable 16-hex pseudonym and the fields are
redacted. Set `log.pii` to store the raw IP and truncated field samples
(`log.sample_fields = false` keeps only the pseudonymised IP even in PII mode).

```json
{"ts":"2026-11-03T12:00:00Z","form":"contact","status":"spam","score":100,
 "reasons":["honeypot: honeypot field filled: website"],"ip":"a1b2c3d4e5f6a7b8",
 "page":"/contacts/","checks":[{"check":"honeypot","status":"spam","score":100,
 "reason":"honeypot field filled: website","evidence":{"field":"website"}}],
 "fields":"redacted"}
```

The WAF writes its own verdict lines through `error_log()`; see
[docs/WAF.md](WAF.md#logging). `FormGuard` writes `var/log/<host>.jsonl`
by default when no explicit `log` section is configured.

## Shared-guard site configuration

A site config wraps the pipeline configuration and adds guard metadata. It is
accepted by `Config::fromFile()`, both guards and the CLI bridges:

```php
<?php
return [
    'site' => 'example.ru',
    'aliases' => ['www.example.ru'],  // other hosts served by this config
    // 'hosts' => ['example.ru', 'www.example.ru'], // alternative spelling
    'mode' => 'shadow',              // off | shadow | enforce
    'form' => 'contact',
    'response' => 'auto',            // auto | json | html | silent | redirect
    // Non-JS form: answer a blocked submission with a redirect instead of the
    // built-in page. `location` must be a local path; `flag` adds flag=1.
    // 'response' => 'redirect',
    // 'redirect' => ['location' => '/?invalid=1#feedback', 'status' => 303, 'flag' => 'spam'],
    'auto' => false,                 // only for integrations/auto-prepend.php

    'match' => ['#^/feedback\.php#'],
    'skip'  => ['#^/admin#', '#^/login#'],

    // Optional WAF shortcuts (same file):
    'waf_mode'     => 'monitor',     // off | monitor | block
    'waf_skip'     => ['#^/admin#i'],// replaces the built-in skip list
    'waf_match'    => ['#^/api/#'],
    'waf_response' => 'auto',

    'config' => [
        'thresholds' => ['spam' => 60],
        'rate_limit' => ['max' => 8, 'window' => 900],
        'waf' => ['enabled' => true, 'mode' => 'monitor'],
    ],
];
```

The guard defaults storage and logging into the module's `var/` tree unless the
site config sets them explicitly (see `FormGuard::boot()`).

`response = redirect` is meant for a form that posts without JavaScript: the
guard answers `303` (or the configured `status` 300–399) with the `Location`
header, `X-Spam-Guard: blocked`, `Cache-Control: no-store` and an empty body.
`location` must be a local path starting with `/` (a full URL or `//host` is
refused and the guard falls back to the HTML page); `flag` appends `<flag>=1` to
the location, keeping an existing query string and the `#fragment`.

**Host aliases.** A request is matched to its configuration in this order:

1. an explicit file named after the host — `<HTTP_HOST>.php`, or the file with a
   leading `www.` dropped (`www.example.ru` → `example.ru.php`);
2. a file whose configuration names the host in `site`, `aliases` or `hosts`
   (compared lower-case, without port or trailing dot);
3. `default.php`.

`FormGuard`, `WafGuard` and `bin/spam-doctor` share the same lookup
(`SiteConfig::locate()`). The canonical site stays the `site` value of the
configuration: storage, logs, the rejected registry and the `site` field of log
lines are derived from it, not from the alias host. When no file matches the
host name, the guard falls through to `default.php` (`mode=off`) and protection
is silently disabled — so an additional host name (an old domain, a subdomain)
must be listed in `aliases` / `hosts`, or get its own `<host>.php` file.

## Fail2Ban and auto-ban (2.1)

| Key | Default | Meaning |
|---|---|---|
| `autoban.enabled` | `false` | enable the application-level IP ban |
| `autoban.threshold` | `5` | hard-spam events inside the window before the ban |
| `autoban.window` | `3600` | counting window, seconds |
| `autoban.ttl` | `86400` | ban duration, seconds |
| `fail2ban.enabled` | `false` | write `PHPFSC BAN …` lines for the jail |
| `fail2ban.log_path` | `storage/fail2ban.log` | log file followed by the jail; site configs use `var/log/sites/<site>.f2b.log` |
| `fail2ban.site` | `''` | token written into `site=` |
| `fail2ban.emit_on` | `both` | report hard form spam (`spam`), WAF blocks (`waf`) or both |
| `fail2ban.min_score` | `60` | minimum verdict/block score to report |

Banned IPs live in the same storage as rate-limit counters (`storage.*`), so
`ban:<ip>` entries expire with `autoban.ttl`. `AutoBan::unban()` removes an
entry; a failed storage call never blocks a form.

### Language rules (`language.*`)

The whole section is **off by default** and is opt-in per site. Two signals live
here: mixed-script detection (“Пpивет” mixes Cyrillic and Latin letters) and
the Cyrillic requirement, now configurable per field.

| Key | Default | Meaning |
|---|---|---|
| `language.enabled` | `false` | master switch for the check |
| `language.mixed_script_score` | `20` | points per mixed-script word |
| `language.max_score` | `40` | cap for the mixed-script contribution (1–100); missing-score contributions add up per field up to 100 |
| `language.require_cyrillic` | `false` | global switch used by the legacy `fields` list and as the default for map entries |
| `language.missing_score` | `40` | global default for a field without Cyrillic; `60` where a Latin-only name alone must reach the spam threshold |
| `language.min_letters` | `2` | global default: a value with fewer letters is not punished |
| `language.fields` | name-like fields | list (legacy) or map `field => rules` |
| `language.exclude` | `[]` | fields the language check never inspects (neither signal); `fields.exclude` applies too |
| `language.mixed_script.enabled` | `true` | mixed-script detection (a boolean `language.mixed_script` is also accepted) |
| `language.mixed_script.fields` | `[]` | fields for mixed-script; empty = every non-excluded field (2.3.0 behaviour) |
| `language.mixed_script.exclude` | `[]` | fields excluded from mixed-script only |

**`language.fields` as a list** (legacy, 2.3.0): the listed fields require
Cyrillic when the global `require_cyrillic` is `true`; `min_letters` and
`missing_score` come from the global keys. An empty list means the built-in
name fields (`name`, `fio`, `first_name`, `last_name`, `surname`, `имя`,
`фамилия`, `фио`, …).

**`language.fields` as a map** — each field carries its own rule; any field,
free-text `message` included, can be named explicitly:

```php
'language' => [
    'enabled' => true,
    'fields' => [
        'name' => [
            'require_cyrillic' => true,
            'min_letters' => 2,
            'missing_score' => 60,        // a Latin-only name alone is spam
        ],
        'message' => [
            'require_cyrillic' => true,
            'min_letters' => 10,          // short replies are not punished
            'missing_score' => 40,        // suspicious, the mail still goes through
            'min_cyrillic_ratio' => 0.15, // Cyrillic letters / all letters in the field
        ],
    ],
    'exclude' => ['email', 'phone', 'topic', 'page_url'],
    'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
],
```

- A map entry may be `true`/`false` (shorthand for `require_cyrillic`) or an
  array with any subset of `require_cyrillic`, `min_letters`, `missing_score`,
  `min_cyrillic_ratio`; missing keys fall back to the global `language.*`
  settings.
- A field is checked only when `require_cyrillic` is `true` (or
  `min_cyrillic_ratio` > 0): the value must have at least `min_letters` letters,
  and is penalised when it has no Cyrillic letter or when the Cyrillic share of
  its letters is below `min_cyrillic_ratio`. Empty values and values without
  letters are not punished.
- `missing_score` adds up per failing field (capped at 100).
- Field names are compared ignoring case and separators: `first_name`,
  `firstName`, `FirstName` are one field.
- `language.exclude` and the global `fields.exclude` remove a field from both
  signals; `mixed_script.exclude` removes it from mixed-script only.
- `forms.<id>.language` overrides these settings through the usual recursive
  merge; lists are replaced, map entries merge per field (set
  `require_cyrillic => false` to disable a field for one form).
- The reason and `evidence` name the field, its letter count, its Cyrillic
  count and the ratio (`fields_without_cyrillic`,
  `fields_low_cyrillic_ratio`, `field_details`, `mixed_fields`).
- Invalid values (`min_letters` < 1, a ratio outside 0..1, unexpected types) do
  not break the check: the rule is dropped or corrected, a line
  `[language] configuration: …` goes to `error_log()`, and the check continues
  fail-open. `bin/spam-doctor` reports the same warnings before traffic.

## Honeypot, traps and autofill (2.5.0)

A hidden text input named `website` is a well-known browser autofill target: on
a default configuration the browser or a password manager filled the hidden
honeypot fields with the visitor's e-mail, and the submission was rejected as
100-point spam (level2.ru, 2026-12-19). Three layers now prevent that:

- **Dynamic honeypot on the shared secret.** `Honeypot::secret()` reads
  `behavioral.honeypot.secret` and falls back to `time_trap.secret` (the same
  fallback `JsChallenge` uses). A site that already signs time-trap tokens gets
  the rotating `_hp_<12 hex>` field rendered by `FormProtector::fields()` and the
  `dynamic_honeypot` check registered by `SpamChecker::defaultChecks()` without
  extra configuration. The static list is rendered only when dynamic mode is off
  (`behavioral.honeypot.dynamic = false`, or no secret at all).
- **Server-only traps.** `website` is no longer in the rendered default
  `honeypot.fields` (`['_fs_hp']`); it lives in `honeypot.traps` (`['website']`)
  — checked as hard spam when posted, never rendered. In static mode
  `FormProtector` renders `behavioral.honeypot.static` when set, otherwise
  `honeypot.fields`.
- **Autofill echo guard.** `honeypot.autofill_guard` (default `true`): when a
  filled honeypot value equals the value of a non-honeypot field (ignoring case
  and surrounding space, at least 3 characters) **and** the value looks like an
  e-mail address or phone number (2.6.1), the fill is treated as autofill, not
  abuse: `honeypot` and `dynamic_honeypot` return HAM with reason
  `honeypot value duplicates field "email" (autofill ignored)` and evidence
  `autofill_ignored` / `autofill_field`. A duplicated arbitrary string (for
  example `John Smith` in both `name` and `website`) no longer disarms the
  honeypot; set the guard to `false` for the blind behaviour.
- The rendered inputs carry autofill opt-out attributes: `autocomplete="off"`,
  `autocapitalize="off"`, `spellcheck="false"`, `data-lpignore="true"`,
  `data-1p-ignore="true"`, `data-bwignore="true"`, `data-form-type="other"`.

| Key | Default | Meaning |
|---|---|---|
| `honeypot.enabled` | `true` | run the static/trap check |
| `honeypot.fields` | `['_fs_hp']` | rendered in static mode and checked |
| `honeypot.traps` | `['website']` | checked only; legacy bot traps, never rendered |
| `honeypot.score` | `100` | hard spam score of a filled honeypot |
| `honeypot.autofill_guard` | `true` | ignore an e-mail/phone-shaped honeypot value duplicating a real field's value (2.6.1) |
| `behavioral.honeypot.dynamic` | `true` | rotating `_hp_<12 hex>` names when a secret is available |
| `behavioral.honeypot.secret` | `''` | own secret (≥16 chars); falls back to `time_trap.secret` |
| `behavioral.honeypot.missing_score` | `10` | dynamic mode: neither expected field posted |
| `behavioral.honeypot.static` | unset | static-mode list; overrides `honeypot.fields` for rendering and checking |

For a static `index.html` (no PHP-rendered fields) keep
`behavioral.honeypot.dynamic = false`, use a neutral hidden field name — avoid
`website` — and rely on the autofill guard for the rest.

## Client IP and trusted proxies (2.6.0, hardened in 2.6.1)

Proxy headers (`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`) are sent by the
client and are therefore untrusted unless the request came from your own reverse
proxy. They are **ignored by default**: the client IP is `REMOTE_ADDR`. List the
proxy addresses or CIDR ranges in `ip.trusted_proxies` (IPv4 or IPv6; a single
string is accepted; `waf.trusted_proxies` works as an alias when the main list
is empty). Catch-all / unspecified entries (`0.0.0.0/0`, `::/0`, `0.0.0.0`, `::`)
are dropped.

Only when `REMOTE_ADDR` matches that list is a header address accepted:
`CF-Connecting-IP`, then `X-Real-IP`, then `X-Forwarded-For`. Since 2.6.1 the
default `ip.xff_position = rightmost` walks `X-Forwarded-For` from the right and
takes the first hop that is not itself a trusted proxy (the address added by the
nearest trusted proxy); a malformed hop breaks the chain and falls back to
`REMOTE_ADDR`. `ip.xff_position = leftmost` restores the legacy left-most parse
for compatibility, but is unsafe behind an append-mode nginx
(`proxy_add_x_forwarded_for`). IPv4-mapped IPv6 addresses are canonicalised to
plain IPv4 for storage keys and CIDR matching.

```php
'ip' => [
    'trusted_proxies' => ['127.0.0.1', '10.0.0.0/8'], // local nginx / cloudflare ranges
    'xff_position' => 'rightmost',                     // default; leftmost is legacy opt-in
],
```

The resolver is used by `Context::fromServer()`, `RequestData::fromGlobals()`,
`WafRequest::fromGlobals()` (the WAF), both guards and the endpoint rate limiter.
If your site sits behind a proxy and the list is empty, every request is
attributed to the proxy address and a spoofed `X-Forwarded-For` can no longer
reach rate limits, auto-ban or Fail2Ban logs. `bin/spam-doctor` prints a note
while the list is empty.

## HTTP endpoint security (2.6.0)

| Key | Default | Meaning |
|---|---|---|
| `endpoint.key` | `''` | shared key sent in `X-Spam-Checker-Key`, compared with `hash_equals`; generate 64 hex chars with `bin2hex(random_bytes(32))` |
| `endpoint.require_key` | `true` | fail closed: with an empty key every request gets `503` and an `error_log()` line; `false` keeps the legacy open endpoint and logs a warning (trusted local use only) |
| `endpoint.max_body_bytes` | `65536` | request body cap (was 256 KiB before 2.6.0) |
| `endpoint.max_fields` | `100` | field count cap (was 200 before 2.6.0); context headers are capped at 50 entries of 8 KiB |
| `endpoint.trust_client_ip` | `false` | 2.6.1: ignore `context.ip` from the JSON body unless explicitly enabled; otherwise use the transport IP (with `ip.trusted_proxies`) |
| `endpoint.trust_client_time` | `false` | 2.6.1: ignore `context.now` unless enabled (when enabled, only ±300 s from server time is accepted) |
| `endpoint.rate_limit.enabled` | `true` | per-IP limiter for the HTTP bridge |
| `endpoint.rate_limit.max` / `window` | `30` / `60` | requests per window per client IP; checked before authentication; `429` with `Retry-After` |

A storage failure disables the limiter fail-open and is logged; internal errors
return a generic `internal error` envelope while details stay in `error_log()`.
`form` is validated against `[A-Za-z0-9_.-]{1,64}` (anything else becomes
`default`), and `match`/`expected` evidence entries are stripped from the JSON
response (2.6.1). A per-session CSRF token is still the application's
responsibility; the endpoint does not replace CSRF protection.

## Security defaults (2.6.1)

2.6.1 closes the 2026-12 external audit (41 findings: 6 High, 15 Medium, 20 Low)
and applicable PHP-Shield classes. Full report:
[security-audit-2026-12.md](security-audit-2026-12.md).

| Area | 2.6.1 default / behaviour |
|---|---|
| `fields.array_penalty` / `fields.oversized_penalty` | `10` / `30`; arrays are flattened (depth ≤ 4, 20 KiB), oversized FormGuard requests are scored instead of skipped |
| `ip.xff_position` | `rightmost`; malformed chain → `REMOTE_ADDR`; catch-all CIDR entries dropped |
| `endpoint.trust_client_ip` / `trust_client_time` | `false` |
| `rate_limit.per_form` | `false` (per-IP bucket) |
| `sql_injection.exclude` / `xss.exclude` | `[]`; both checks scan every field and URL-decoded variants |
| total text scanned by content checks | 128 KiB cap |
| `rejected.allowed_hosts` | `[]`; replay authorised against the canonical site host, never the recorded Host |
| secrets | `CHANGE-ME`/`demo-secret`/`your-secret` are `InvalidConfigException` placeholders |
| state directories | `FileStorage`/`FileCache` create `0700`, refuse foreign owners/overly open default dirs and symlinks |
| `config/spam-checker.example.php` | no fallback secret; set `SPAM_CHECKER_SECRET` |
| WAF | JSON-escape/HTML-entity decoding, URI normalization for skip/match, NUL/UTF-8 scrub, evidence hidden in bridge output |

## Registry of rejected forms (2.2)

When the drop-in guard blocks a submission, the payload would normally be lost.
`RejectedStore` keeps one JSON record per rejection (payload, client, verdict and
all check outcomes) so it can be reviewed and replayed with
`bin/rejected-forms`. See [REJECTED-FORMS.md](REJECTED-FORMS.md) for the record
format, CLI and operational notes.

| Key | Default | Meaning |
|---|---|---|
| `rejected.enabled` | `true` | persist blocked submissions; a registry error is fail-open |
| `rejected.store_payload` | `true` | store fields/body; `false` keeps metadata only and disables replay |
| `rejected.path` | `''` | explicit per-site directory; default `dirname(dirname(storage.path))/rejected/<site>` |
| `rejected.retention_days` | `30` | TTL in days; `0` disables automatic expiry |
| `rejected.max_records_per_site` | `2000` | hard cap; the oldest records are pruned first |
| `rejected.max_bytes_per_record` | `262144` | hard record size; truncation sets `truncated=true` and adds a marker |
| `rejected.store_files` | `false` | copy uploads next to the record so a replay can be multipart |
| `rejected.capture_suspicious` | `false` | also store `suspicious` verdicts (they never block, so `would_reject=false`) |
| `rejected.store_headers_secrets` | `false` | keep Cookie/Authorization for inspection; they are never replayed |
| `rejected.allowed_hosts` | `[]` | 2.6.1: canonical hosts accepted as a replay target; empty = configured site; the recorded request Host is never trusted |

The registry deliberately stores personal data: it is not pseudonymised like the
verdict log (`log.pii` stays `false`). Access control is the filesystem
(`0700`/`0600`, `.htaccess` deny) plus the CLI's masked output (`--reveal` to
override), and the retention window. The derived root is a top-level `var/rejected`
tree, separate from the per-site counter/cache tree, so permissions, backup and
retention can be managed independently. Since 2.6.1 a `rejected.path` resolving
inside `DOCUMENT_ROOT` is refused, record IDs carry 16 random bytes, updates are
serialised with a lock file, stored/replayed headers strip CRLF/NUL, and the
record keeps `canonical_host` when it differs from the request Host.
