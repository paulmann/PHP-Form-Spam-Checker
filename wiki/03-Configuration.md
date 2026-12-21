# Configuration

One `FormSpamChecker\Config` object is shared by the library, both guards, the CLI bridges and the
HTTP endpoint. It accepts a PHP array returned from a file, a JSON document, or an array passed to
`Config::fromArray()`. Every key is optional, the defaults are safe, and unknown keys are preserved
and ignored — which keeps configuration forward-compatible across upgrades (`docs/CONFIG.md`,
opening paragraph).

## Reading configuration in code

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

The comments are the defaults documented in `docs/CONFIG.md`, section Accessing configuration in
code.

`Config::fromFile()` also accepts a **site configuration**: when the array has a `config` key
together with `site`, `mode`, `match` or `skip`, the inner `config` array is used. The CLI bridges,
the HTTP endpoint and both guards therefore read the same file (`docs/CONFIG.md`, same section).

## Keys worth knowing first

| Key | Default | Meaning | Source |
|---|---|---|---|
| `thresholds.spam` | `60` | capped score at which the verdict becomes spam | `docs/CONFIG.md`, Full default tree |
| `thresholds.suspicious` | `30` | capped score at which the verdict becomes suspicious | same |
| `pipeline.stop_on_spam` | `true` | stop on the first hard spam verdict, saving quota and DNS lookups | same |
| `rate_limit.max` / `window` | `8` / `900` s | requests per IP per window | same |
| `rate_limit.per_form` | `false` | count per IP (default) instead of per form id; set `true` for legacy per-form buckets (2.6.1) | same |
| `ip.xff_position` | `rightmost` | X-Forwarded-For hop behind a trusted proxy: rightmost untrusted (default) or legacy `leftmost` (2.6.1) | same |
| `fields.array_penalty` / `fields.oversized_penalty` | `10` / `30` | score added for array-valued fields or a request body over the 8 MiB guard budget (2.6.1) | same |
| `length.max` / `hard_max` | `5000` / `20000` | suspicious above `max`, hard spam above `hard_max` | same |
| `links.max` | `2` | links allowed in the whole message | same |
| `language.require_cyrillic` / `language.fields` | `false` / name-like list | per-field Cyrillic rules: a map `field => rules` (2.4) gives each field its own `require_cyrillic`, `min_letters`, `missing_score` and optional `min_cyrillic_ratio`; a Latin-only value adds `missing_score` (40 by default, 60 where it should block) | same |
| `abuseipdb.threshold` | `90` | confidence score that becomes hard spam | same |
| `bayes.min_documents` | `20` | below this the model abstains | same |
| `waf.enabled` / `mode` | `false` / `monitor` | HTTP firewall switch and starting mode | same |
| `log.pii` | `false` | store the raw client IP and field samples | same |
| `storage.path` | system temp directory | counters, cache and model namespaces | same |

The complete default tree (every section and every comment) is `docs/CONFIG.md`, section Full
default tree; this page does not duplicate it.

## Supported but not materialised keys

Some keys are read by modules without appearing in `Config::defaults()`. Set them explicitly when
you need them (`docs/CONFIG.md`, Keys read by modules but absent from the default tree):

| Key | Read by | Default in code |
|---|---|---|
| `waf.response` | `WafGuard` | `auto` |
| `waf.thresholds.block` | `Waf` | 60 |
| `waf.thresholds.suspicious` | `Waf` | 30 |
| `waf.rules.<name>` as an array | `AbstractRule` | per-rule keys |
| `behavioral.honeypot.static` | `Honeypot` | falls back to `honeypot.fields` |
| `behavioral.js_challenge.max_age` | `JsChallenge` | 86400 |
| `bayes.hard` | `BayesCheck` | `false` |

## Per-form overrides

`forms.<id>` is merged on top of the global tree by `Config::form($id)`. The merge is recursive and
**lists replace** the global value instead of being appended (`docs/CONFIG.md`, Per-form overrides):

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

The form id is what `SpamChecker::check()`, `FormProtector::verify()`, `FormGuard` (`'form'` in the
site configuration) and the CLI (`--form=`) receive. Network checks honour per-form overrides too,
so one busy API form can raise `abuseipdb.threshold` or disable `dnsbl` without touching the rest.

## Environment variables

| Variable | Used by | Source |
|---|---|---|
| `SPAM_CHECKER_CONFIG` | default config path for `bin/spam-check`, `bin/waf-check`, `bin/spam-train` and `public/check.php` | `docs/CONFIG.md` |
| `SPAM_CHECKER_SECRET` | convention for `time_trap.secret` / `behavioral.*.secret` | same |
| `SPAM_CHECKER_KEY` | convention for `endpoint.key` | same |
| `ABUSEIPDB_KEY` | convention for `abuseipdb.api_key` | same |
| `PHP_BIN` | `deploy/install-shared.sh` (default `/opt/php85/bin/php`) | same |
| `SPAM_PHP`, `SPAM_CONFIG` | `examples/node/bridge.mjs` | same |

`.env` files are not loaded by the library: export the variables in the PHP-FPM pool
(`env[ABUSEIPDB_KEY] = …`) or read them in your own bootstrap (`docs/CONFIG.md`). Never commit a
key or secret — the shipped example configuration shows the `getenv()` pattern (`SECURITY.md`,
Secrets and keys).

## Storage, cache and logs

| Path | Derived from | Contains |
|---|---|---|
| counters | `storage.path` | rate-limit counters, `waf/` subdirectory in the shared guard |
| cache | `cache.path` (default `storage.path/cache`) | AbuseIPDB answers, circuit-breaker state, DNS answers, Bayesian model document |
| Bayesian model | `bayes.storage_path` | namespace for the model; the model itself lives in the cache |
| verdict log | `log.path` | append-only JSONL |
| per-site state | `var/sites/<site>/` | counters and, in the guard, `var/log/<site>.jsonl` |

The table follows `docs/CONFIG.md`, Storage and cache paths. Cache drivers are `file` (default),
`memory`/`array` and `none`/`null`; storage drivers are `file` (flock-protected JSON files) and
`memory` (`docs/CONFIG.md`).

Treat `storage.path` as internal data — the cache holds derived network answers keyed by client
IP — and keep it outside the document root with `0770`/`0775` and a group that only the web user
belongs to (`SECURITY.md`, Storage, cache and logs). Since 2.6.1 a directory created by
`FileStorage`/`FileCache` is `0700`; an existing directory owned by another user is refused, the
predictable default directory must not be writable by other users, and symlinked entries are not
followed. Shared `var/` directories are created `1775` by the deploy scripts.

## Logging

`log.enabled` plus `log.path` appends one JSON line per checked submission. By default the client
IP is stored as a stable 16-hex pseudonym and field values are redacted; `log.pii = true` stores
the raw IP and truncated field samples, and `log.sample_fields = false` keeps only the pseudonymised
IP even in PII mode (`docs/CONFIG.md`, Logging; `SECURITY.md`, Storage, cache and logs).

```json
{"ts":"2026-11-03T12:00:00Z","form":"contact","status":"spam","score":100,
 "reasons":["honeypot: honeypot field filled: website"],"ip":"a1b2c3d4e5f6a7b8",
 "page":"/contacts/","checks":[{"check":"honeypot","status":"spam","score":100,
 "reason":"honeypot field filled: website","evidence":{"field":"website"}}],
 "fields":"redacted"}
```

This line is quoted from `docs/CONFIG.md`, Logging. The WAF writes its own verdict lines through
`error_log()`; `FormGuard` writes `var/log/<host>.jsonl` when no explicit `log` section is
configured (`docs/CONFIG.md`, Logging).

## Field exclusions

These field names are excluded from the text heuristics (`keywords`, `links`, `length`,
`repetition`, `language`): `website`, `_fs_hp`, `_fs_ts`, `consent`, `promo`, `tariff`, `device`,
`devices`, `users`, `term`, `model`, `serial`, `verification`, `verificationUntil`. Add
project-specific names with `fields.exclude`; dynamic honeypot names and JS challenge fields are
excluded automatically (`docs/CONFIG.md`, Field exclusions).

Since 2.6.1 the security checks (`sql_injection`, `xss`) **ignore `fields.exclude`** and scan
every field, including `website`, `consent`, `model` and `users`. For an explicit exception use
`sql_injection.exclude` or `xss.exclude` (both default to an empty list).

## Field selection for text checks (2.4)

`keywords`, `links`, `length` and `repetition` accept `fields` (a list, a single name, or
`{include, exclude}`) and `exclude`; names are compared ignoring case and separators. The global
`fields.exclude` always wins for these heuristics, `keywords.scan_fields` is still honoured as the
legacy include list, and the security checks (`xss`, `sql_injection`) scan **every** field
regardless of `fields.exclude` (2.6.1). Example: drop the hidden `page_url` from the link check only
with `'links' => ['exclude' => ['page_url']]` (`docs/CONFIG.md`, Field selection for text checks).

## Honeypot and autofill (2.5)

Browsers and password managers fill hidden text inputs regardless of `autocomplete="off"`: on a
default configuration the entered e-mail landed in `website` and `_fs_hp` and scored 100 (level2.ru,
2026-12-19). The honeypot now works in three layers (`docs/CONFIG.md`, Honeypot, traps and
autofill; `docs/CHECKS.md`, honeypot):

```php
'honeypot' => [
    'enabled' => true,
    'fields' => ['_fs_hp'],          // rendered in static mode and always checked
    'traps' => ['website'],          // legacy server-only trap: checked, never rendered
    'score' => 100,
    'autofill_guard' => true,        // ignore a value that duplicates a real field's value
],
'behavioral' => ['honeypot' => [
    'dynamic' => true,               // rotating _hp_<12 hex> when a secret exists
    'secret' => '',                  // own secret >= 16 chars; falls back to time_trap.secret (2.5)
]],
```

- `Honeypot::secret()` falls back to `time_trap.secret`, so a site that signs time-trap tokens
  renders only the dynamic field and gets `dynamic_honeypot` registered by default.
- `website` moved from the rendered `honeypot.fields` (now `['_fs_hp']`) to `honeypot.traps`:
  bots that post the legacy names are still caught, but the form no longer renders them.
- `honeypot.autofill_guard` ignores a filled honeypot whose value duplicates a non-honeypot field's
  value (case-insensitive, ≥ 3 characters) **and** the value looks like an e-mail address or phone
  number (2.6.1): reason `honeypot value duplicates field "email" (autofill ignored)`, evidence
  `autofill_ignored` / `autofill_field`. A duplicated arbitrary string (for example `John Smith` in
  both `name` and `website`) no longer disarms the honeypot. Set `false` for the blind verdict.
- The rendered inputs carry `data-lpignore`, `data-1p-ignore`, `data-bwignore`,
  `data-form-type="other"`, `autocapitalize="off"`, `spellcheck="false"`.

## Language rules per field (2.4)

With `language.enabled = true`, `language.fields` is either the legacy list (global
`require_cyrillic`, `min_letters`, `missing_score`) or a map `field => rules` where each field —
free text `message` included — carries its own `require_cyrillic`, `min_letters`, `missing_score`
and optional `min_cyrillic_ratio` (Cyrillic letters / all letters in the field):

```php
'language' => [
    'enabled' => true,
    'fields' => [
        'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
        'message' => ['require_cyrillic' => true, 'min_letters' => 10, 'missing_score' => 40],
    ],
    'exclude' => ['email', 'phone', 'topic', 'page_url'],
    'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
],
```

`language.exclude` (and the global `fields.exclude`) remove a field from both language signals;
`language.mixed_script.fields` / `exclude` limit the mixed-script scan. `max_score` caps only the
mixed-script contribution; per-field `missing_score` values add up. Invalid values are logged and
the rule is dropped or corrected (fail-open). Evidence names the field, its letters, its Cyrillic
letters and the ratio (`docs/CONFIG.md`, Language rules; `docs/CHECKS.md`, language).

## Site aliases and response modes (2.4)

A site config may list the other hosts it serves — `'site' => 'example.ru', 'aliases' =>
['www.example.ru']` (or `'hosts' => [...]`). `FormGuard`, `WafGuard` and `bin/spam-doctor` resolve
the same file for every listed host; an explicit `<host>.php` keeps priority and the canonical
`site` still drives storage, logs and the rejected registry (`docs/CONFIG.md`, Shared-guard site
configuration).

`response = auto` answers JSON for `Accept: application/json`, `X-Requested-With:
XMLHttpRequest` or an `/api`-like URI. `response = redirect` answers a blocked non-JS form with
`303` (or the configured `status` 300–399) and `Location`, with an optional result `flag` appended
as `<flag>=1`; a non-local location falls back to the HTML page (`docs/CONFIG.md`, Shared-guard
site configuration).

## 2.6.1 security defaults

The 2.6.1 security release closes the external audit of 2.6.0 and changes these defaults and
behaviours (full report: [docs/security-audit-2026-12.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/security-audit-2026-12.md)):

| Key / area | Default / change |
|---|---|
| `ip.xff_position` | `rightmost`; malformed hops and catch-all CIDRs (`0.0.0.0/0`, `::/0`) are refused |
| `endpoint.trust_client_ip` / `endpoint.trust_client_time` | `false`; `context.ip`/`context.now` are ignored unless enabled |
| `endpoint.max_body_bytes` / `max_fields` | `65536` / `100`; `form` is validated, `match`/`expected` evidence is stripped |
| `rate_limit.per_form` | `false` (IP-wide bucket) |
| `fields.array_penalty` / `fields.oversized_penalty` | `10` / `30` |
| `sql_injection.exclude` / `xss.exclude` | `[]` (security checks scan every field) |
| `rejected.allowed_hosts` | `[]`; replay is checked against the canonical site host, not the request Host |
| `time_trap.secret` / `behavioral.*.secret` | `CHANGE-ME`/`demo-secret`/`your-secret` are configuration errors |
| `waf.max_body_bytes` | remains 1 MiB; JSON-escapes and HTML entities are decoded, URI skip/match is normalised |

The shipped `config/spam-checker.example.php` no longer contains a fallback secret; set
`SPAM_CHECKER_SECRET` or the configuration fails when the time trap is enabled.

## 2.1 keys: auto-ban and Fail2Ban

The 2.1 release adds two sections, both disabled by default: `autoban.*` (application-level IP ban)
and `fail2ban.*` (writing the `PHPFSC BAN` lines). Their keys, defaults and behaviour are described
in [Fail2Ban and Auto-Ban](06-Fail2Ban-And-AutoBan); the full table is `docs/CONFIG.md`, section
Fail2Ban and auto-ban (2.1).

## Next

- [Checks](04-Checks) — what each key actually changes.
- [WAF](05-WAF) — the `waf.*` subtree in practice.
