# Security policy

## Supported versions

| Version | Supported |
|---|---|
| `2.6.2+` | yes |
| `2.6.1` | upgrade to 2.6.2 (security fixes) |
| `2.6.0` | upgrade to 2.6.2 (security fixes) |
| `2.5.x` | security fixes only |
| `2.4.x` and older | no — upgrade to 2.6 |

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability.

Report it privately via GitHub Security Advisories
("Security" → "Report a vulnerability" on the repository) or by e-mail to the
maintainer listed on the GitHub profile. Include:

- affected version/commit;
- a minimal reproduction (payload, configuration, PHP version);
- impact assessment (false negative, false positive, DoS, RCE, data leak,
  network egress, WAF bypass).

You will receive an acknowledgement within 72 hours and a remediation plan.

## Security model

**2.6.1 hardening (see `docs/security-audit-2026-12.md`).** The Host header is
validated as a DNS name and can never escape `config/sites`; replay targets are
checked against the configured canonical host, not the recorded Host; array
fields are flattened and scored; SQL/XSS checks inspect every field; the HTTP
bridge ignores client-supplied IP/time unless explicitly trusted; X-Forwarded-For
uses the rightmost untrusted hop; placeholder secrets are configuration errors;
and `/tmp` state directories are created `0700` with owner/permission checks.
Full list of fixed and residual findings: `docs/security-audit-2026-12.md`.

The checker processes **untrusted input** from two layers: form submissions
(fields, context) and, when the WAF is enabled, the whole HTTP request (method,
URI, query, headers, cookies, body). Defensive rules that apply to everything
in 2.0:

- no `eval`, no shell execution, no `unserialize()`, no dynamic includes from
  user input;
- no SQL and no template rendering — the library returns value objects;
- plain PHP 8.5, no runtime Composer dependency; parser and analyser
  dependencies are `require-dev` only;
- a check or rule that throws is caught and **fails open**: a broken check never
  blocks a form, a broken WAF rule never blocks a request;
- every network lookup is opt-in through configuration and can be disabled per
  form.

### Time-trap and challenge tokens

- The time-trap token is HMAC-SHA-256 over a canonical payload, base64url
  encoded, compared with `hash_equals`, and bound to the form id.
- The JS challenge token is the same construction plus a numeric challenge; since
  2.6.0 (token version 2) the challenge is derived from
  `HMAC(secret, formId | timestamp | nonce)`, so every token carries its own
  nonce-bound value; version 1 tokens stay verifiable until their `max_age`
  expires. The answer is not a secret (the client must compute it), the
  signature prevents tokens being minted for another form or time.
- Secrets must be at least 16 characters (the hard minimum the token code
  accepts). Since 2.6.0 anything shorter than 32 characters logs a warning in
  `bin/spam-doctor` and `error_log()`, and the example placeholder `CHANGE-ME`
  is called out explicitly. Recommended: 64 hex characters from
  `bin2hex(random_bytes(32))`, stored outside the web root and never committed.
  A secret shorter than 16 characters is a configuration error that fails open —
  never a silently weak token. A weak secret lets an attacker who observes one
  token forge tokens for other forms or times, or predict dynamic honeypot names.
- Dynamic honeypot names use
  `HMAC-SHA-256(secret, formId|hourBucket)`; the current and previous hour are
  accepted.

### Client IP and trusted proxies (2.6.0, tightened in 2.6.1)

- Proxy headers (`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`) are
  attacker-controlled: any client can send them. They are **ignored by default**
  and the client IP is always `REMOTE_ADDR`.
- Only when `REMOTE_ADDR` matches an entry of `ip.trusted_proxies` (an IP or
  CIDR range, IPv4 or IPv6; `waf.trusted_proxies` is accepted as an alias when
  the main list is empty) does the resolver take a header address:
  `CF-Connecting-IP`, then `X-Real-IP`, then `X-Forwarded-For`. Since 2.6.1 the
  default `ip.xff_position = rightmost` walks `X-Forwarded-For` from the right
  and takes the first hop that is not itself a trusted proxy; a malformed hop
  breaks the chain and falls back to `REMOTE_ADDR`. Catch-all/unspecified
  trusted-proxy entries (`0.0.0.0/0`, `::/0`, `0.0.0.0`, `::`) are refused, and
  IPv4-mapped IPv6 addresses are canonicalised to IPv4.
- This applies to `Context::fromServer()`, `RequestData::fromGlobals()`, the WAF
  (`WafRequest::fromGlobals()`), `FormGuard`/`WafGuard` and the endpoint rate
  limiter. A site behind nginx on localhost or behind Cloudflare must list its
  proxy addresses, otherwise every request is attributed to the proxy and a
  spoofed `X-Forwarded-For` can no longer poison rate limits, auto-ban or
  Fail2Ban logs. `bin/spam-doctor` prints a note when the list is empty.

### HTTP endpoint (public/check.php, 2.6.0)

- **The API key is required by default.** With `endpoint.require_key = true`
  (default) and an empty `endpoint.key`, every request is refused with
  `503` and an `error_log()` entry — fail closed, not open. Set `endpoint.key`
  (64 hex characters from `bin2hex(random_bytes(32))`, sent in
  `X-Spam-Checker-Key`, compared with `hash_equals`) or explicitly set
  `endpoint.require_key = false` for a trusted local-only endpoint (a warning
  is logged).
- A per-IP rate limit (`endpoint.rate_limit`, default 30 requests per 60 s)
  runs **before** authentication and answers `429` with `Retry-After`, so a key
  brute-force attempt is throttled too. A storage failure disables the limiter
  fail-open and is logged.
- Input caps: `endpoint.max_body_bytes` (64 KiB, was 256 KiB), `endpoint.max_fields`
  (100, was 200), at most 50 context headers of 8 KiB each.
- Since 2.6.1 `context.ip` and `context.now` from the JSON body are ignored unless
  `endpoint.trust_client_ip` / `endpoint.trust_client_time` are explicitly
  enabled (when time trust is enabled only ±300 s is accepted); `form` must
  match `[A-Za-z0-9_.-]{1,64}`. The response strips `match`/`expected` evidence
  entries instead of echoing submitted values or expected honeypot names.
- Internal error details (paths, exception messages) stay in the server log;
  the client receives `{"status":"error","error":"internal error"}` and invalid
  JSON gets a generic message. Responses are encoded with
  `JSON_INVALID_UTF8_SUBSTITUTE` so malformed input cannot crash the serializer.
- The endpoint should still sit on an internal interface or behind the web
  server's access control; the key and the rate limit are defence in depth.

### Network egress

All network access is **disabled by default**. When enabled, exactly these
destinations are contacted:

| Module | Destination | Data sent | Cache |
|---|---|---|---|
| `abuseipdb` | `https://api.abuseipdb.com/api/v2/check` (HTTPS) | the client IP, `maxAgeInDays`, the API key in the `Key` header | outcome per IP for `cache_ttl` (6 h) |
| `dnsbl` | the configured DNSBL zones (`zen.spamhaus.org`, `bl.spamcop.net`) | the reversed client IP as a DNS name | answers via `CachedResolver` |
| `spf` | DNS TXT for the claimed e-mail domain | the domain name | answers via `CachedResolver` |
| `dmarc` | DNS TXT `_dmarc.<domain>` | the domain name | answers via `CachedResolver` |
| `waf` `ip_reputation` | whatever check is injected (typically AbuseIPDB) | only the client IP (a `RequestData` with empty fields is passed) | via that check |

No form content, message text, e-mail body or file is ever sent. DNS resolvers
are system resolvers unless you inject your own `ResolverInterface`; a
privacy-sensitive deployment can point them at a local resolver and audit the
zone list.

PSR adapters (`Psr18ClientAdapter`, `Psr16CacheAdapter`, `Psr6CacheAdapter`,
`Psr3LoggerAdapter`) are only used when the application passes a PSR object
explicitly; nothing loads them in the default runtime path.

### Secrets and keys

| Secret | Config key | Use |
|---|---|---|
| Time-trap / challenge HMAC | `time_trap.secret`, `behavioral.js_challenge.secret`, `behavioral.honeypot.secret` | signing, token binding, dynamic names |
| HTTP endpoint key | `endpoint.key` | `X-Spam-Checker-Key`, constant-time compared |
| AbuseIPDB key | `abuseipdb.api_key` | sent only to `api.abuseipdb.com` |

Rules:

- generate every HMAC secret and API key with `bin2hex(random_bytes(32))`
  (64 hex characters). Secrets shorter than 32 characters log a warning in
  `bin/spam-doctor` and `error_log()`; shorter than 16 characters is a
  configuration error; `endpoint.key` is mandatory by default (503 without it);
- read secrets from the environment (`getenv()` in the config file) or from a
  PHP-FPM pool `env[…]` directive; never commit them;
- the CLI bridges accept `--config=` and `SPAM_CHECKER_CONFIG`, and the site
  configs are read by the web user — keep them `644` and free of credentials
  that the web user must not see;
- rotate the endpoint key and HMAC secrets on a schedule or after any suspected
  exposure. Rotating the HMAC secret invalidates in-flight time-trap tokens
  (users re-submit the form) and every dynamic honeypot name.

### Storage, cache and logs

- File storage writes small JSON files named `sha256(key).json` under
  `storage.path`, uses `flock` for atomic updates and garbage-collects expired
  entries. A storage key never becomes a path.
- The cache holds derived network answers, including **client IP addresses**
  (as cache keys that are hashed by the file adapter) and their reputation
  outcome. Treat `storage.path` as internal data: `0770`/`0775` with a group
  that only the web user belongs to, outside the document root.
- The verdict log pseudonymises the client IP (`sha256`, 16 hex) and redacts
  all field values unless `log.pii` is explicitly enabled; PII mode also honours
  `fields.exclude`.
- The WAF logs method, URI, client IP and rule reasons through `error_log()`.
  Evidence contains a truncated payload fragment or short metadata (rule,
  location, field name), never the whole body or a whole field value.
- The Bayesian model stores token counts and document counts only — never the
  training documents. The model file is written through the cache adapter and
  an unreadable model is treated as "untrained" (fail open).

### WAF

- Disabled by default; when enabled it starts in `monitor` mode. A blocked
  request receives `403` (configurable), `X-WAF: blocked`, `Cache-Control:
  no-store`.
- Administrative areas are protected by a default skip list; an explicit
  `waf_skip` replaces it. Never let a false positive block `/admin`, `/login`
  or an authenticated API.
- The request body is read once from `php://input` and capped by
  `waf.max_body_bytes` (default 1 MiB); multipart and binary bodies are excluded
  from content signature scanning.
- A request that the WAF cannot evaluate (configuration error, rule exception,
  storage failure for `rate_limit`, timeout) is allowed. Availability is
  preferred over blocking when the firewall itself is broken.
- The WAF is not a replacement for output encoding, prepared statements, CSRF
  protection or transport limits. A signature-based WAF raises the cost of
  automated abuse; it does not prove an application safe.

### Denial of service

- `length.max` / `length.hard_max` cap inspected field sizes.
- `endpoint.max_body_bytes` (default 64 KiB since 2.6.0) caps the HTTP bridge
  body, `endpoint.max_fields` (100) caps the field count and the per-IP
  `endpoint.rate_limit` (30 / 60 s) bounds request volume; the WAF caps its own
  body at `waf.max_body_bytes`.
- AbuseIPDB has a per-IP cache, an HTTP timeout (`abuseipdb.timeout`, default
  2 s), a `429` back-off without in-process retries, and a circuit breaker
  (3 consecutive failures → 5 min open) so a slow API cannot pin PHP workers.
- DNS lookups are cached and SPF evaluation is bounded by
  `spf.lookup_limit` (default 10, RFC 7208 budget).
- `pipeline.stop_on_spam` stops the run after the first hard spam verdict,
  skipping the network checks.

## Out of scope

- Spam that is indistinguishable from legitimate text (the library is a filter,
  not an oracle).
- Denial of service at the HTTP server layer (reduce with nginx limits; see
  [docs/WAF.md](docs/WAF.md#nginx--php-fpm)).
- Compromise of the host or of the application embedding the checker.
- WAF bypasses that require guessing the rule set or crafting payloads the
  documented rules do not claim to catch.
- A malicious administrator: someone who can edit `config/sites/<host>.php` can
  disable every protection.
