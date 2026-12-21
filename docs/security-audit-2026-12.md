# Security audit 2026-12 — PHP-Form-Spam-Checker 2.6.1

This document records the external audit of v2.6.0 (commit `77d9923`), the
cross-check against the PHP-Shield self-audit, and what changed in 2.6.1.

## 1. PHP-Shield self-audit cross-check

`PHP-Shield` (`docs/security-review.md`) recorded **64 findings across five
reviews**: 17 in 2.0.0 (F-01…F-17), 15 in 2.2.0 (S-01…S-15), 14 in 2.2.1
(V-01…V-14), 5 in 3.0.0 (W-01…W-05) and 13 in 3.0.1 (D-01…D-13; 1 Critical,
3 High, 6 Medium, 3 Low).

The applicable classes were checked against PHP-Form-Spam-Checker and fixed
where the code shared the pattern; the rest are application-only (admin
dashboard, database, TOTP/WebAuthn) and do not exist in this library:

| PHP-Shield class | PHP Form Spam Checker | Status |
|---|---|---|
| X-Forwarded-For leftmost spoofing (F-01/V-01) | `ClientIp` trusted-proxy resolution | Fixed: rightmost untrusted hop, malformed chain falls back to `REMOTE_ADDR` |
| Catch-all trusted ranges (S-07/V-14) | `ip.trusted_proxies` | Fixed: `/0` and unspecified addresses are dropped |
| IPv4-mapped IPv6 (V-11/D-12) | `ClientIp::validIp()` | Fixed: canonicalised to plain IPv4 |
| URL/HTML/JSON-encoded payloads (F-07/S-05/V-07) | WAF + SQL/XSS checks | Fixed: URL/HTML/JSON variants, decode budget, 128 KiB text cap |
| Malformed UTF-8 / NUL body (V-07/D-07) | text checks + WAF | Fixed: UTF-8 scrub, NUL stripped from scannable text |
| Quadratic regex / ReDoS (V-09/D-03) | `Patterns`, WAF rules | Fixed: possessive XSS quantifiers, regex-failure handling |
| URI normalization (W-01) | `FormGuard`/`WafGuard` skip/match | Fixed: `UriNormalizer` (decode, dot segments, duplicate slashes) |
| CRLF header injection (W-03/M-10) | replay + stored request headers | Fixed: CRLF/NUL stripped on store/replay and multipart MIME type |
| Oversized body read before limit (V-10) | `FormGuard` / `WafRequest` | Fixed: oversized requests are scored, not silently skipped |
| Findings exposed to callers (V-08) | HTTP bridge response | Fixed: `match`/`expected` evidence stripped from JSON |
| Storage in predictable `/tmp` (F-08/M-8) | `FileStorage`/`FileCache` | Fixed: `0700`, owner/permission checks, symlink refusal |
| Example secret accepted (S-13/M-7) | `Config::secret()` | Fixed: `CHANGE-ME`/`demo-secret`/`your-secret` throw |
| Payload redaction / recursion (F-13/D-10) | `RejectedStore` | Already bounded; header/length limits retained |
| Admin CSRF, DB, TOTP, WebAuthn, GeoIP, rule feed | not present | Not applicable |

## 2. z.ai audit of v2.6.0 — 41 findings (6 High, 15 Medium, 20 Low)

Full report: `Аудит_безопасности_PHP-Form-Spam-Checker.docx` (21 pages) and the
developer prompt `Промт_агенту_разработки.md` supplied on 2026-12-21.

### High — fixed

| ID | Finding | Fix |
|---|---|---|
| H-1 | `Host` path traversal in `SiteConfig::locate()` → config swap / RCE | DNS-style host validation, invalid host → `default.php`, realpath containment, `slug()` strips `..` |
| H-2 | Replay of rejected submission to attacker-chosen Host | `canonical_host`/`rejected.allowed_hosts`; `checkTarget()` no longer trusts recorded Host |
| H-3 | Array fields invisible to all checks | `RequestData` flattens arrays (depth ≤ 4, 20 KiB) and adds `fields.array_penalty` |
| H-4 | `fields.exclude` disabled SQL/XSS checks | security checks scan every field; opt-in `sql_injection.exclude`/`xss.exclude` only |
| H-5 | HTTP bridge trusted `context.ip`/`now`/`form` | server time, transport IP, `endpoint.trust_client_ip`/`trust_client_time` opt-in, form id validation, IP-wide rate-limit default |
| H-6 | Root `init-site-state.sh` argument injection | slug/user/group validation, no re-chown of existing paths, sticky shared dirs, logs 0640 |

### Medium — fixed

M-1 XFF rightmost; M-2 UTF-8/preg failure handling; M-3 WAF JSON/HTML
decoding; M-4 URI normalization for skip/match; M-5 honeypot autofill guard
requires email/phone-shaped values; M-6 URL decoding in SQL/XSS checks;
M-7 placeholder secrets rejected and example fallback emptied; M-8 state
directory ownership/permissions; M-9 terminal output sanitizer; M-10 CRLF in
replay headers/MIME type; M-11 sticky bit on shared directories; M-12 CSRF
warning in docs/wiki/examples; M-13 128 KiB total text cap + possessive
patterns + regex failure → suspicious; M-14 NFKC/Cf normalisation and
confusable folding; M-15 oversized bodies scored instead of skipped.

### Low — fixed or tracked

Fixed: L-1 (`gc()` locking/age guard), L-2 (`RejectedStore::update()` file
lock), L-3 (multipart MIME sanitisation), L-4 (Actions pinned by SHA), L-5
(PSR-16 key hashing), L-7 (endpoint evidence stripping), L-8 (log files 0640),
L-12 (`slug()` rejects `..`), L-14 (replay response read cap), L-16 (7-day
token compromise documented), L-19 (symlink checks), L-20 (docroot refusal,
16-byte record entropy).

Tracked as explicit residual backlog (documented risk, not exploitable without
additional local access/configuration): L-6 (JS challenge remains a cost, not
a proof; nonce-bound v2 already shipped in 2.6.0), L-9 (log line sanitisation
is partial — log module remains best-effort), L-10 (DNS phase has no global
timeout; limit is rate-limit + resolver cache), L-11 (fixed-window overshoot
≤ 2×max documented), L-13 (`storage.driver=memory` is per-worker; doctor
documentation), L-15 (site config permissions remain operator-controlled),
L-17 (time-trap replay documentation), L-18 (WAF CPU budget is bounded per
request by `waf.max_body_bytes`).

## 3. Verification

- PHP 8.5.14, PHPUnit 13.4.5: **738 tests, 3101 assertions, OK**.
- PHPStan level max: **0 errors**.
- `php -l` over all changed PHP files: 0 syntax errors.
- Regression coverage added in `tests/Unit/SecurityAuditV261Test.php` and
  nine existing suites updated for the new secure defaults.
