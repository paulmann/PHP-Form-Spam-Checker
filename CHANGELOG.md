# Changelog

All notable changes to this project are documented here. The format is
[Keep a Changelog](https://keepachangelog.com/en/2.0.0/) 2.0.0, and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.6.2] - 2026-12-26
### Security

- **OCR/static-analysis audit hardening.** CLI bridges (`bin/spam-check`, `bin/waf-check`) guard bootstrap failures and keep the JSON/exit-code contract, `public/check.php` hides PHP errors and fails closed on bootstrap, `integrations/waf.php`/`auto-prepend.php` fail open with try/catch, `integrations/guard.php` is idempotent, `autoload.php` validates PSR-4 names and always registers its fallback.
- **WAF verdict and mode parity.** `WafCommand` honours `waf.mode` (`off`/`monitor`/`block`), `waf_skip`/`waf_match` and degrades rate-limit storage fail-open; `Config::fromFile()` carries top-level `waf_*` overrides into `config.waf`; `WafVerdict` rejects blocked/status mismatches; `WafFinding` forbids escalating `body_too_large`.
- **Input and output hardening.** `ReplayRequest` refuses partial stored uploads and scheme/port changes; `RejectedStore` removes upload copies on purge/prune/expiry, rejects invalid ids in `update()` and hashes the raw body; `TerminalSanitizer` strips C1 controls and CR, `ErrorLogLogger` cannot be log-injected, `CheckEndpoint` strips more user-derived evidence keys, `FormGuard` uses the `default` slug for unknown hosts.
- **Bypass and DoS fixes.** `UnicodeTokenizer` keeps combining marks (`\p{M}`) and pre-truncates by bytes; `TextNormalizer` extracts JSON strings from decoded variants and strips BOM; `RequestData` scrubs field-name UTF-8; `LanguagePolicy` honours empty/disabled `language.fields`; `Honeypot` handles int keys; `FormProtector` renders the dynamic field when the static check is off and skips an unconfigured time-trap token; `SpfEvaluator` validates CIDR prefix bounds and counts host terms before IPv6 short-circuit; `FileStorage` keeps the fixed window (TTL preserved on increment), holds `LOCK_EX` during GC and checks write results; `MemoryStorage`/`ArrayCache` use a live clock; `SpfCheck`/`SubdomainCheck` score sentinels use explicit flags; `RepetitionCheck`, `XssCheck`, `SqlInjectionCheck`, `EmailCheck`, `KeywordCheck`, `LinkCheck`, `RateLimitCheck`, `UserAgentCheck`, `TimeTrapCheck`, `CheckOutcome`, `SpamPipeline`, `Model` and `Classifier` clamp/validate inputs and fix persistence/load safety.
- **Replay and reporting.** `RejectedFormsCommand` sanitises all error output, honours explicit `--path`, refuses dot-only slugs, checks `markReplayed()`/HTTP result, and computes `personal_data` when the record is revealed; `DoctorCommand` handles the default config without a bogus host warning and encodes JSON with a fallback; `TrainCommand` validates inputs before `reset()` and rejects duplicate options; `ReplayRequest` preserves the upload field name and reports upload read failures as `InvalidArgumentException`.

### Fixed

- `coverage-gate.php` reads Clover `<metrics>` correctly and stops counting `method` lines as statements; the fallback gate parses report totals.
- `SiteConfig` cache keys include file size with `clearstatcache()`, invalid-host warnings are rate-limited; `CachedResolver` short-caches empty answers; `DnsGetRecordResolver` skips null MX; `Psr18ClientAdapter` rewinds its body stream and wraps construction errors; `CurlClient` sets `CURLOPT_NOSIGNAL`; `AutoBan` storage failures fail open.
- Documentation anchors and TOC fixed (`README.hi.md`, `docs/CONFIG.md`, `docs/WAF.md`); integration example links point to files.

## [2.6.1] - 2026-12-21

### Security

- **External security audit (z.ai, 41 findings: 6 High, 15 Medium, 20 Low) remediated.** Full report and cross-check against the PHP-Shield self-audit (64 findings across five reviews): `docs/security-audit-2026-12.md`.
- **Host header cannot escape config/sites (H-1).** `SiteConfig` validates DNS-style host names, sends invalid hosts to `default.php`, verifies `realpath` containment and strips `..` from slugs.
- **Replay target is authorised by the canonical site host (H-2).** `RejectedStore` records `canonical_host`/`rejected.allowed_hosts`; `ReplayRequest::checkTarget()` no longer trusts a Host header controlled by the spammer.
- **Array fields are visible to every check (H-3).** `RequestData` flattens arrays (depth ≤ 4, 20 KiB) and adds `fields.array_penalty` (10).
- **SQL/XSS checks scan every field (H-4).** Global `fields.exclude` no longer hides payloads; explicit `sql_injection.exclude`/`xss.exclude` default to empty.
- **HTTP bridge no longer trusts client IP/time/form (H-5).** Server time and transport IP are used unless `endpoint.trust_client_ip`/`trust_client_time` are explicitly enabled (false by default); `form` is validated; `rate_limit.per_form` defaults to false.
- **Deployment script validates arguments (H-6).** `init-site-state.sh` checks slug, user and group, never re-chowns existing paths, creates shared dirs `1775` and logs `0640`.
- **Medium hardening (M-1…M-15).** Rightmost untrusted X-Forwarded-For hop; catch-all proxies and IPv4-mapped IPv6 handling; UTF-8 scrub and regex-failure fallback; WAF JSON-escape/HTML-entity decoding; URI normalization for skip/match; narrower honeypot autofill guard; placeholder secrets rejected; state directory permissions and symlink checks; terminal output sanitizer; CRLF strip in replay; sticky shared dirs; CSRF warning; 128 KiB total text cap and possessive patterns; NFKC/Cf normalization; oversized bodies scored.
- **Low-risk fixes.** RejectedStore update lock, safer GC, multipart MIME sanitisation, SHA-pinned GitHub Actions, hashed PSR-16 keys, endpoint evidence stripping, `0640` logs, docroot refusal for rejected registry, 16-byte record IDs, symlink refusal, replay response cap.

## [2.6.0] - 2026-12-20

### Added

- **Per-IP rate limit for the HTTP bridge (`endpoint.rate_limit`, default
  `enabled`, 30 requests per 60 s).** Checked before authentication, so a key
  brute-force attempt is throttled as well: `429` with a `Retry-After` header.
  The counter is kept in the configured storage under
  `endpoint-rate:<sha256(ip)>`; a storage failure disables the limiter
  fail-open and is logged. Each client IP has its own bucket.
- **Trusted-proxy aware client IP resolution** (`Support\ClientIp::resolve()`,
  `ip.trusted_proxies`, IPv4 and IPv6 CIDR ranges, `waf.trusted_proxies`
  accepted as an alias). When `REMOTE_ADDR` matches a trusted proxy the first
  valid header is used — `CF-Connecting-IP`, then `X-Real-IP`, then the first
  valid entry of `X-Forwarded-For`.
- **`endpoint.require_key`** (default `true`): the HTTP endpoint is fail-closed.
  With an empty `endpoint.key` every request gets `503` and one `error_log()`
  line. Set `endpoint.require_key = false` to keep the legacy unauthenticated
  endpoint for trusted local use (a warning is logged once).
- **`endpoint.max_fields`** (default `100`, accepted range 1–1000) and context
  header caps: at most 50 headers, name up to 100 bytes, value up to 8192
  bytes.
- **`Support\SecretStrength`**: `warning()` / `warnOnce()` report secrets shorter
  than 32 characters and the `CHANGE-ME` placeholder, recommending
  `bin2hex(random_bytes(32))`. Wired into `CheckEndpoint`, `Honeypot`,
  `JsChallenge`, `Config::secret()` and `bin/spam-doctor`.
- `bin/spam-doctor` prints an `endpoint:` line, an `ip: trusted_proxies` line
  and a `notes:` block (for example when `ip.trusted_proxies` is empty), and
  validates the ranges of the new `endpoint.*` keys.

### Changed

- **Behaviour change: the HTTP endpoint requires `endpoint.key` by default.**
  An existing bridge configuration without a key answers `503` until a key is
  set or `endpoint.require_key` is explicitly `false`.
- **Behaviour change: proxy headers are ignored by default.**
  `X-Forwarded-For`, `X-Real-IP` and `CF-Connecting-IP` are only read when
  `REMOTE_ADDR` is listed in `ip.trusted_proxies`. Applies to `Context`,
  `RequestData`, `WafRequest`, the guards and the endpoint. A site behind
  nginx/Cloudflare must list its proxy addresses; `bin/spam-doctor` notes an
  empty list.
- The HTTP bridge caps were tightened: `endpoint.max_body_bytes` 256 KiB →
  64 KiB, field count 200 → 100.
- `JsChallenge` token version 2: the challenge is derived from
  `HMAC(secret, formId|timestamp|nonce)`, so every issued token carries its own
  nonce-bound value. Version 1 tokens remain verifiable until their `max_age`
  expires.
- `composer.json` requires PHP `>=8.5.14`; CI matrix is `8.5.14` (coverage leg
  on 8.5.14). `symfony/filesystem` and friends updated to v8.2.2 for dev
  tooling (composer audit clean).

### Fixed

- **Internal error details no longer leak through the HTTP bridge.**
  Unexpected exceptions return `{"status":"error","error":"internal error"}`
  with a generic HTTP 500 while the message and trace stay in `error_log()`.
- **Invalid JSON and invalid UTF-8 payloads** are answered with a generic
  `400 {"status":"error","error":"invalid JSON"}` instead of a PHP warning or
  an empty body; `json_encode()` uses `JSON_INVALID_UTF8_SUBSTITUTE`.
- `bin/spam-doctor` no longer prints a `shorter than 16 characters` warning for
  `behavioral.honeypot.secret`: the check now uses the shared 32-character
  strength warning.

### Security

- `CheckEndpoint::isAuthorized()` returned `true` for an empty key — an exposed
  `public/check.php` accepted unauthenticated requests. Fixed: fail-closed
  `require_key` (503 + log) unless explicitly opted out.
- Client IP was taken from `CF-Connecting-IP` / `X-Real-IP` / `X-Forwarded-For`
  unconditionally, letting any client spoof the IP used for rate limits,
  auto-ban and Fail2Ban logs. Fixed by `ClientIp` + `ip.trusted_proxies`.
- Secrets of 16–31 characters were silently accepted; now warned in doctor and
  logs (`SecretStrength`), with `bin2hex(random_bytes(32))` guidance and the
  `CHANGE-ME` placeholder flagged.
- `JsChallenge` answer was a pure function of `formId` and timestamp; a nonce
  in token v2 makes each token's challenge distinct without breaking v1.
- Endpoint DoS surface reduced: 64 KiB body, 100 fields, 50 headers, rate limit
  before authentication.

## [2.5.0] - 2026-12-19

### Added

- **`honeypot.autofill_guard`** (default `true`): a filled honeypot whose value
  merely duplicates a non-honeypot field's value (case-insensitive, at least 3
  characters — the autofilled e-mail) is ignored instead of producing hard
  spam: reason `honeypot value duplicates field "email" (autofill ignored)`,
  evidence `autofill_ignored` / `autofill_field`. Applies to `honeypot` and to
  `dynamic_honeypot` in both dynamic and static mode; set it to `false` to
  restore the blind hard verdict.
- **`honeypot.traps`** (default `['website']`): legacy names that are checked
  but never rendered by FormProtector; `Honeypot::trapFields()` and
  `Honeypot::checkedStaticFields()`.
- `CheckOutcome::ham()` accepts optional evidence.

### Changed

- Default `honeypot.fields` is `['_fs_hp']` (was `['website', '_fs_hp']`);
  `website` lives in `honeypot.traps`, so bots posting it are still caught.
- `FormProtector::fields()` renders the static list from
  `behavioral.honeypot.static` when set, falling back to `honeypot.fields` —
  matching what `dynamic_honeypot` checks in static mode.
- Sites that configured only `time_trap.secret` now get `dynamic_honeypot`
  registered and its field rendered; a submission without the expected `_hp_…`
  field adds `behavioral.honeypot.missing_score` (10).
- `bin/spam-doctor` shows `honeypot.traps` next to `fields` and evaluates the
  effective honeypot secret including the `time_trap.secret` fallback.

### Fixed

- **Browser/password-manager autofill no longer rejects a real registration.**
  A default configuration rendered the static hidden inputs `website` and
  `_fs_hp`; the browser filled them with the entered e-mail and the honeypot
  check turned that into a hard 100-point spam verdict (level2.ru,
  2026-12-19). Three changes close the gap:
  - `Honeypot::secret()` falls back to the shared `time_trap.secret`, as
    documented since 2.0 and already done by `JsChallenge`. A site that signs
    its time-trap tokens now gets the dynamic honeypot by default:
    `FormProtector::fields()` renders only the hour-rotating `_hp_<12 hex>`
    field, and `SpamChecker::defaultChecks()` registers `dynamic_honeypot`
    instead of falling back to the static names.
  - `website` moved from the default `honeypot.fields` (rendered) to the new
    server-only `honeypot.traps`: a submission carrying it is still hard spam,
    but FormProtector never renders that autofill-attracting name again.
  - Rendered honeypot inputs carry autofill opt-out attributes
    (`data-lpignore`, `data-1p-ignore`, `data-bwignore`, `data-form-type="other"`,
    `autocapitalize="off"`, `spellcheck="false"`).

## [2.4.0] - 2026-12-16

### Added

- **Unified field selection for text checks:** `keywords`, `links`, `length`
  and `repetition` accept `fields` (a list or `{include, exclude}`) and
  `exclude`, matched ignoring case and separators; `keywords.scan_fields` and
  the global `fields.exclude` keep working, and the security checks (`xss`,
  `sql_injection`) still scan every non-excluded field. A field can now be
  dropped from one check (for example `links.exclude => ['page_url']`) without
  a global `fields.exclude` entry.
- **Static HTML form recipe and example:** `examples/static-form/` — a static
  `index.html` plus handler and site config showing which checks work without
  PHP-rendered fields (WAF, fixed honeypot, rate limit, text checks, per-field
  language rules), which to keep off (`time_trap`, dynamic honeypot,
  `js_challenge`), how to pick `response` (auto for `fetch` with
  `X-Requested-With`, `redirect` for plain posts) and how to exclude technical
  fields from the text checks only. Documented in `docs/INTEGRATION.md` and
  `docs/INTEGRATION.ru.md`.
- **`response = redirect` for non-JS forms:** a site config may set
  `'response' => 'redirect'` with `'redirect' => ['location' => '/?invalid=1#feedback',
  'status' => 303, 'flag' => 'spam']`. A blocked submission is answered with a
  `303` `Location` (the flag is appended as `<flag>=1`, existing query and
  fragment kept) instead of the built-in HTML page; a non-local location or a
  missing section falls back to the HTML page.
- **AJAX detection in `response = auto`:** `FormGuard` and `WafGuard` answer
  JSON not only for `Accept: application/json` or an `/api`-like URI but also
  for `X-Requested-With: XMLHttpRequest`, as `fetch`/XHR forms send it.
- **`bin/rejected-forms` keeps file ownership:** a record rewritten by
  `ignore` / `replay` keeps its uid, gid and mode; a new record and new
  registry directories inherit the owner of the registry directory instead of
  the process euid (so a root-run CLI no longer leaves root-owned `0600`
  records the PHP-FPM user cannot read). `--owner=USER[:GROUP]` (POSIX)
  overrides the owner of written files; the docs recommend `runuser -u <site> --`.
- **`bin/spam-doctor`** — configuration and integration diagnostics without
  traffic: syntax and types, warnings for unknown keys, the config file
  selected for a site (aliases included), `mode` / `form` / `response` /
  `match` / `skip`, the enabled checks with their fields, the effective
  `language` filter, and access to storage, log, cache, fail2ban log and the
  rejected registry (also as another unix user with `--user`). `--json` for
  machines; exit codes 0 OK, 1 warning or configuration problem, 2 fatal.
- **Host aliases** — a site config can list the other host names it serves:
  `'site' => 'example.ru', 'aliases' => ['www.example.ru']` (or
  `'hosts' => [...]`). `FormGuard` and `WafGuard` find the same config for
  every listed host, the explicit `<host>.php` file keeps priority, and the
  canonical `site` still drives storage, logs and the rejected registry.
- **Per-field language rules** (`language.fields` as a map): any field — free
  text `message` included — can carry its own `require_cyrillic`,
  `min_letters`, `missing_score` and optional `min_cyrillic_ratio` (Cyrillic
  letters / all letters in the field); missing keys fall back to the global
  `language.*` settings. `language.exclude` removes a field from both language
  signals, `language.mixed_script.fields` / `exclude` limit the mixed-script
  scan to chosen fields (an empty list keeps the 2.3.0 behaviour of scanning
  every non-excluded field), and `language.mixed_script.enabled` switches that
  signal off. The legacy list form of `language.fields` keeps working.
- The language `reason` and `evidence` name the field, its letter count, its
  Cyrillic count and the ratio: `fields_without_cyrillic`,
  `fields_low_cyrillic_ratio`, `field_details`, `mixed_fields`, `mixed_words`.

### Changed

- `language.max_score` caps the mixed-script contribution; per-field
  `missing_score` values add up per field (up to 100). A field configured with
  `missing_score => 60` therefore reaches the spam threshold even with the
  default `max_score` 40.
- Invalid `language` configuration (`min_letters` < 1, a ratio outside 0..1,
  unexpected types) no longer risks a broken check: the offending rule is
  dropped or corrected, a `[language] configuration: …` warning goes to
  `error_log()`, and the check runs fail-open.
- `language.fields` may name free-text fields explicitly (for example
  `message` with `min_letters => 10` and `missing_score => 40`); the
  documentation no longer claims that free text is never checked — it is
  checked only when the field is chosen on purpose.

## [2.3.0] - 2026-12-11

### Added

- `WafFinding::$escalate` — the abuse-vs-reject distinction: an escalating
  finding may be reported to Fail2Ban / the auto-ban, a non-escalating one only
  blocks the current request. Defaults to `true`, so existing rules keep their
  behaviour.
- `WafFinding::$code` — a stable machine identifier for a reject kind
  (`WafFinding::CODE_BODY_TOO_LARGE`).
- `WafVerdict::escalates()` and `WafVerdict::isReject()` — the verdict-level
  view of the same distinction, consumed by `WafGuard::reportSecurityTools()`.

### Fixed

- **An oversized request body is no longer a bannable offence.** The WAF
  `protocol` rule flagged a body above `waf.max_body_bytes` as a *hard* finding,
  and the guard reported every hard block to Fail2Ban. A user attaching a file
  larger than the text-scan budget (default 1 MiB) therefore took the whole
  white IP offline. Now an oversized body is a **reject**, not abuse: the
  guard answers `413 Payload Too Large` (`X-WAF: rejected`) naming the limit and
  never reports the IP to Fail2Ban or the application auto-ban. Multipart
  uploads are skipped by the size check entirely — file bytes are not
  pattern-scanned, and their transport limit belongs to nginx
  `client_max_body_size` and PHP `post_max_size` / `upload_max_filesize`.

## [2.2.0] - 2026-11-06

### Added

- **Registry of rejected (unsent) forms** (`FormSpamChecker\Integration\RejectedStore`):
  when the drop-in guard blocks a submission — a spam verdict in `enforce` mode
  or a WAF block, plus an opt-in `suspicious` verdict that never blocked — the
  full submission is persisted **before** the blocking response: request
  method/URI/query/scheme/host/URL, form key, site, verdict with every check
  outcome, client (IP, User-Agent, Referer, Origin, Accept-Language), raw POST
  fields (values untrimmed, arrays preserved), upload metadata (name, size, MIME,
  SHA-256; bytes optional) and the headers needed to replay. One JSON file per
  record, written atomically, directories `0700` / files `0600` with a
  `.htaccess` deny; bounded by `rejected.retention_days`,
  `rejected.max_records_per_site` and `rejected.max_bytes_per_record`
  (truncation marker + `truncated=true`). Fail-open: a registry error never
  blocks or unblocks a form.
- **`bin/rejected-forms`** — `list` (triage columns: site, form, score, status,
  e-mail/phone present, first reason), `show <id>` (masked by default,
  `--reveal` prints personal data), `replay <id>` (dry run by default,
  `--confirm` sends, original rejection reason printed first, same-host guard
  with `--allow-host-change`), `ignore <id> --reason=`,
  `purge --older-than=DAYS [--confirm]`; `--json` for machines; exit codes
  0/1/2/3 documented in the file header.
- **`FormSpamChecker\Integration\ReplayRequest`** — rebuilds the replayable
  request (method, URL, urlencoded or multipart body, replay-relevant headers)
  and performs it through a stream context. Replayed uploads become
  `multipart/form-data` only from stored bytes; Cookie/Authorization are never
  replayed; a record whose uploads were not stored is refused instead of being
  sent incomplete.
- **Configuration** — new `rejected` block (`enabled`, `store_payload`, `path`,
  `retention_days`, `max_records_per_site`, `max_bytes_per_record`,
  `store_files`, `capture_suspicious`, `store_headers_secrets`), enabled by
  default. The derived directory is `dirname(dirname(storage.path))/rejected/<site>`,
  i.e. `var/rejected/<site>` for the shared guard — a separate top-level tree,
  not the per-site counter/cache tree.

### Security

- The registry **deliberately stores personal data** (that is what makes a
  replay possible), unlike the pseudonymised verdict log where `log.pii` stays
  `false`. Access is controlled by filesystem permissions (`0700`/`0600`,
  `.htaccess` deny for Apache, tree kept outside the document root) and by
  `retention_days`; `bin/rejected-forms` masks fields, bodies, query strings and
  user-agents until `--reveal` is passed on purpose.
- Cookie, Authorization, Proxy-Authorization and X-Api-Key are dropped unless
  `rejected.store_headers_secrets` is enabled for inspection, and are **never**
  replayed. Replay refuses a different host without `--allow-host-change`.

### Notes

- Timestamps are stored twice on purpose: `ts` is ISO-8601 **with an explicit
  offset** (`date('c')`, server timezone), `ts_utc` is the same instant in UTC
  with a `Z` suffix, and `ts_epoch` is used for sorting. Do not treat one as the
  other: mixing local time labelled `Z` with UTC (a trap seen in the company
  portal, where `tickets.created_at` drifted three hours from
  `ticket_events.created_at`) makes a rejection timeline unusable.
- Existing enforce/WAF test fixtures now disable `rejected` so the suite writes
  no registry files; the registry itself is covered by the new
  `RejectedStoreTest` / `ReplayRequestTest` / `RejectedFormsCommandTest` with a
  positive capture fixture and clean/suspicious decoys.

## [2.1.2] - 2026-11-04

### Added

- **Cyrillic requirement for names** (`language.require_cyrillic`): an **opt-in**
  rule for Russian-language forms. The configured name-like fields (`name`,
  `fio`, `first_name`, `last_name`, `surname`, …, case/separator-insensitive)
  must contain at least one Cyrillic letter; a value with letters but no
  Cyrillic adds `language.missing_score` points. E-mail, company and free-text
  fields are never checked, and `language.fields`, `min_letters` and `max_score`
  tune the rule.
- The rule is **disabled by default** (`language.enabled` and
  `require_cyrillic` are `false`) and is enabled per site only where it is
  wanted: `'missing_score' => 60` makes a Latin-only name alone reach the spam
  threshold, `40` keeps the verdict at "suspicious".

## [2.1.0] - 2026-11-03

### Added

- **Application-level auto-ban** (`autoban`): after N hard-spam events inside a
  time window the client IP is banned in shared storage for a TTL; the new
  `autoban` pipeline check rejects it before any other check runs. Fail-open,
  configurable per site (`enabled`, `threshold`, `window`, `ttl`).
- **Fail2Ban bridge** (`FormSpamChecker\Security\Fail2Ban`): every hard-spam
  verdict (form pipeline) and every hard WAF block appends a single sanitized
  line `PHPFSC BAN ip=… site=… form=… score=… reason=…` to a configured log
  file, ready for a Fail2Ban filter/jail. `emit_on` selects `spam`, `waf` or
  `both`; `min_score` filters low-confidence events.
- Deployment guidance: Fail2Ban filter/jail, firewall ban limited to
  http/https, `ignoreip` for admin hosts, plus AbuseIPDB `threshold = 100`
  guidance (deployments use 100; library default stays 90).

### Security

- Fail2Ban log lines are LF-only, fields are token-sanitized (no whitespace or
  newline injection) and appended with `LOCK_EX`; reporting errors never change
  a verdict. Lines start with an ISO-8601 timestamp so the jail needs no
  "match without timestamp" fallback (the filter and jail are in
  [docs/WAF.md#fail2ban](docs/WAF.md#fail2ban)).
- `CurlClient` no longer calls the deprecated `curl_close()` (PHP 8.5).

## [2.0.0] - 2026-11-03

The 2.0 line rebuilds the internals around an ordered pipeline and explicit
value objects, and adds four new layers: a behavioural honeypot/JS challenge, IP
reputation and DNS blocklists, mail-domain authentication, a Bayesian
classifier, and an HTTP firewall. Every new module is **disabled by default**;
existing 1.x integrations keep working (see *Backward compatibility* under
Changed).

### Added

- **Ordered pipeline** — `FormSpamChecker\Pipeline\SpamPipeline` with early exit
  on the first hard spam (`pipeline.stop_on_spam`) and fail-open handling of
  throwing checks.
- **Value objects** — `Data\RequestData`, `Data\CheckOutcome`, `Data\CheckStatus`
  (`spam|ham|uncertain|error`), `Data\Verdict`.
- **PSR-shaped abstractions with bundled adapters** — `Http` (Curl client,
  PSR-18 adapter), `Cache` (file/array/null, PSR-16/PSR-6 adapters), `Log`
  (PSR-3-shaped interface, error-log/null/PSR-3 adapters), `Dns` (resolver
  interface, `dns_get_record` implementation, cached resolver).
- **Behavioural layer** — dynamic honeypot with hourly HMAC-derived field names
  (`DynamicHoneypotCheck`, `Behavioral\Honeypot`), JS challenge with a signed
  token and a self-contained inline script (`JsChallengeCheck`,
  `Behavioral\JsChallenge`, CSP-hash friendly).
- **IP reputation** — `Check\AbuseIpdbCheck`: AbuseIPDB v2 `check` endpoint,
  per-IP cache (6 h default), `threshold` (90), `maxAgeInDays`, `429`
  back-off from `Retry-After`/`X-RateLimit-Reset`, circuit breaker
  (`failures` 3 / `cooldown` 300 s), `fail_open`, no network for private or
  invalid addresses.
- **DNS blocklists** — `Check\DnsblCheck`: IPv4 and IPv6 (nibble) reversal,
  multiple zones, `127.0.0.0/24` listing detection, hard spam on a hit.
- **Mail-domain authentication** — `Check\SpfCheck` and `Check\DmarcCheck`
  (`Support\SpfEvaluator`, `Support\EmailAddress`); domain-level trust signals
  that only contribute a score, never a hard verdict.
- **Bayesian classifier** — `Bayes\Classifier`, `Bayes\UnicodeTokenizer`
  (lower-cased Unicode words + bigrams), `Bayes\Model`,
  `Bayes\CacheModelStorage`; multinomial naive Bayes with Laplace smoothing,
  probability clamped to `[0.01, 0.99]`, abstains below `min_documents`.
  Trained through `bin/spam-train` (`--ham`, `--spam`, `--text-ham`,
  `--text-spam`, `--stats`, `--reset`).
- **WAF** — `Waf\Waf`, `Waf\WafRequest`, `Waf\WafVerdict`, `Waf\WafFinding`,
  `Waf\RuleInterface`, `Waf\AbstractRule` and nine rules: `sql_injection`,
  `xss`, `path_traversal`, `command_injection`, `scanner`, `header_injection`,
  `protocol`, optional `ip_reputation`, optional `rate_limit`. Modes
  `off|monitor|block`, default skip list for admin areas, JSON/HTML/silent
  responses, fail-open.
- **WAF drop-in** — `integrations/waf.php` + `Integration\WafGuard` for PHP
  sites (same per-site config file as the form guard, optional top-level
  `waf_mode`, `waf_skip`, `waf_match`, `waf_response`).
- **WAF CLI bridge** — `bin/waf-check` (`--json`, `--base64`, `--stdin`,
  `--config`); exit codes `0` allow, `2` block, `3` error.
- **Form verdict CLI bridge** — `bin/spam-check` (1.x contract; per-check
  statuses now use the 2.0 vocabulary).
- **Quality gates in CI** — PHP CS Fixer (PSR-12/PER-CS2), PHPStan `level: max`
  with strict rules and bleeding edge, Psalm taint analysis, PHPUnit with
  `failOnWarning`/`failOnRisky`/`failOnDeprecation`, coverage gate on line and
  method coverage (`tools/coverage-gate.php`), `php -l` over `src`, `tests`,
  `bin`, `integrations`, `config`, `public`, `examples`, `tools`.
- **Configuration sections** — `pipeline`, `http`, `cache`, `abuseipdb`,
  `dnsbl`, `spf`, `dmarc`, `dkim` (reserved), `bayes`, `behavioral`, `waf`.
  All disabled by default; unknown keys are preserved.
- **Documentation** — `README.md` / `README.ru.md` rewritten for 2.0,
  `docs/WAF.md`, `docs/MIGRATION-1-to-2.md`, updated `docs/CONFIG.md`,
  `docs/CHECKS.md`, `docs/INTEGRATION.md`, `docs/INTEGRATION.ru.md`,
  `SECURITY.md`, and new examples (`examples/waf.php`,
  `examples/abuseipdb.php`, `examples/bayes-train.php`).
- **Examples** — `examples/plain-form.php` uses the 2.0 configuration;
  `examples/node/bridge.mjs` documents both the form and the WAF bridge.

### Changed

- The default pipeline builds checks through
  `SpamChecker::defaultChecks($config, $storage, …)`; network and behavioural
  checks are registered only when enabled and only after the local checks.
- `SpamChecker` accepts optional `LoggerInterface`, `HttpClientInterface`,
  `CacheInterface` and `ResolverInterface` collaborators (constructor and
  `fromConfig()`); a `RequestData` can be passed to `checkRequest()`.
- `FormProtector::fields()` now renders the dynamic honeypot and the JS
  challenge when they are configured; static honeypot rendering is unchanged.
- `FormGuard` keeps the 1.x `off|shadow|enforce` modes and `config/sites`
  format; it additionally understands the `auto` flag at the top level.
- Verdict logging stores richer evidence and uses the 2.0 check names.
- Deployment scripts update code only and never rewrite ownership under
  `var/` (multi-user hosts); per-site state is initialised by
  `deploy/init-site-state.sh`.
- Dependencies are unchanged in the runtime path (`ext-json`, `ext-mbstring`;
  `ext-curl` is needed only for the bundled HTTP client), and PHP 8.5 remains
  the requirement (`>=8.5`, as in 1.x).
- `FormSpamChecker\Verdict` moved to `FormSpamChecker\Data\Verdict`;
  `FormSpamChecker\Pipeline` moved to `FormSpamChecker\Pipeline\SpamPipeline`.
  Type hints and imports must be updated.
- `bin/spam-check` per-check `checks[].status` changed from
  `clean|suspicious|spam` to `spam|ham|uncertain|error`. The top-level status
  and exit codes are unchanged.
- A check's "suspicious" result is expressed as `HAM` **with a positive score**
  instead of a separate status.
- The WAF identifies scanners by explicit path and User-Agent markers; it does
  not score User-Agent entropy (deliberately: entropy is not a reliable signal).
- **Backward compatibility (kept; no code changes required):**
  - `FormSpamChecker\SpamChecker` — constructor, `check(array $fields,
    ?Context, string $formId): Verdict`.
  - `FormSpamChecker\FormProtector` — `fields()`, `verify()`, `verifyRequest()`.
  - `FormSpamChecker\Integration\FormGuard` — `boot()`, `run()`, `evaluateFor()`.
  - `bin/spam-check` — options, top-level JSON output and exit codes `0/1/2/3`.
  - `public/check.php` — POST JSON service, `endpoint.key` /
    `X-Spam-Checker-Key`, status codes 400/403/405/413/500.
  - `config/sites/<host>.php` — the 1.x shared-guard format, including
    `site`, `mode`, `form`, `response`, `match`, `skip`, `auto`, `config`.
  - `FormSpamChecker\Status` — `clean`, `suspicious`, `spam`.
  - `FormSpamChecker\Config` — array/JSON/PHP-file loading, dot access, deep
    merge, per-form overrides.

### Deprecated

- `dkim` check: the `dkim` configuration section is accepted and reserved, but
  no `FormSpamChecker\Check\DkimCheck` ships in 2.0.0 and the pipeline does not
  register one.
- `behavioral.js_challenge.min_ms`: accepted in configuration and documented as
  reserved, not enforced yet (the token age is checked through `max_age`).

### Removed

- `FormSpamChecker\CheckInterface`, `CheckResult`, `Submission` and the
  `FormSpamChecker\Checks\*` classes are removed. Custom checks implement
  `FormSpamChecker\Check\SpamCheckInterface` and receive
  `Data\RequestData`, returning `Data\CheckOutcome` (see
  `docs/MIGRATION-1-to-2.md`).

[Unreleased]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.6.2...HEAD
[2.6.2]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.6.1...v2.6.2
[2.6.1]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.6.0...v2.6.1
[2.6.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.1.2...v2.2.0
[2.1.2]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.1.0...v2.1.2
[2.1.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/paulmann/PHP-Form-Spam-Checker/commits/v2.0.0
