# PHP Form Spam Checker

A layered, dependency-free anti-spam pipeline and HTTP firewall for any PHP form: local heuristics
first, then behavioural signals, IP reputation, DNS blocklists, mail-domain authentication and a
Bayesian classifier, with an optional WAF over the whole HTTP request. No captcha, no runtime
Composer dependencies, and every verdict carries evidence — which checks ran, with which scores,
and why (`README.md`, opening paragraph).

![PHP Form Spam Checker](https://github.com/paulmann/PHP-Form-Spam-Checker/raw/main/assets/social-preview.png)

The current release is **2.6.2** (2026-12-26, `CHANGELOG.md`, section `[2.6.2]`): hardening patch
that closes the OCR/static-analysis audit without changing the public API — fail-safe CLI/HTTP
bridges, WAF mode and verdict parity, replay/rejected-store hardening, input clamps and storage
locking. Version 2.6.1 (2026-12-21) closed 41 external-audit findings (6 High, 15 Medium, 20 Low):
Host-traversal guard, canonical replay host, array-field visibility, SQL/XSS field coverage,
untrusted HTTP-bridge context, deploy-script validation, rightmost XFF, URI/WAF decoding; see
`docs/security-audit-2026-12.md`.
Version 2.6.0 (2026-12-20) delivered the fail-closed HTTP endpoint, trusted-proxy client IP, secret
strength warnings, nonce-bound JS challenge and PHP 8.5.14. Version 2.5 (2026-12-19) fixed honeypot autofill false
positives; 2.4 (2026-12-16, section `[2.4.0]`) added per-field language rules, host aliases and
`bin/spam-doctor`; 2.3 turned an oversized body into a reject; 2.2 added the registry of rejected
forms; 2.1 added the firewall bridge and deployment hardening:

- **Static-analysis audit hardening** (2.6.2) — CLI/HTTP bridges fail safe on bootstrap, WAF
  `mode`/`skip`/`match` and `waf_*` overrides stay consistent, replay refuses partial uploads and
  scheme/port changes, rejected-store purge removes upload copies, terminal/log/endpoint output is
  sanitised, and tokenizer/SPF/storage/Bayes inputs are clamped and validated.
- **Security hardening** (2.6.0) — `endpoint.require_key` (default `true`) refuses requests with
  `503` when `endpoint.key` is empty; per-IP `endpoint.rate_limit` (30 / 60 s) before
  authentication; `endpoint.max_body_bytes` 64 KiB and `endpoint.max_fields` 100; proxy headers are
  ignored unless `REMOTE_ADDR` is in `ip.trusted_proxies`; secrets shorter than 32 characters and
  `CHANGE-ME` are reported; JS challenge token v2 binds the challenge to a per-token nonce.
- **External audit hardening** (2.6.1) — 41 z.ai findings (6 High, 15 Medium, 20 Low) and the
  applicable PHP-Shield classes closed: Host/config traversal, canonical replay host, array-field
  visibility, SQL/XSS field coverage (ignoring `fields.exclude`), untrusted HTTP-bridge context,
  deploy-script validation, rightmost XFF hop, URI/WAF decoding, placeholder secrets and state
  permissions; full report in `docs/security-audit-2026-12.md`.
- **Autofill-safe honeypot** (2.5.0) — `Honeypot::secret()` falls back to `time_trap.secret`, so a
  site that signs time-trap tokens renders the rotating `_hp_<12 hex>` field and runs
  `dynamic_honeypot` by default; `website` moved from the rendered `honeypot.fields` to the
  server-only `honeypot.traps`; `honeypot.autofill_guard` ignores a honeypot value that duplicates a
  real field's value (the autofilled e-mail); inputs carry autofill opt-out attributes.
- **Per-field language rules and field selection** (2.4.0) — `language.fields` accepts a map
  `field => rules` (each field, free text included, has its own `require_cyrillic`, `min_letters`,
  `missing_score`, optional `min_cyrillic_ratio`); `language.exclude` and
  `language.mixed_script.fields`/`exclude` narrow both signals; `keywords`, `links`, `length` and
  `repetition` accept `fields` / `exclude`.
- **Host aliases and diagnostics** (2.4.0) — `site` / `aliases` / `hosts` in a site config are
  honoured by `FormGuard`, `WafGuard` and `bin/spam-doctor`, which validates the config and checks
  storage, log, cache, fail2ban and rejected paths (also as the PHP-FPM user with `--user`).
- **Guard responses** (2.4.0) — `response = auto` treats `X-Requested-With: XMLHttpRequest` as
  AJAX; `response = redirect` answers a blocked non-JS form with `303` to a local `location`.
- **Registry ownership** (2.4.0) — `bin/rejected-forms` keeps uid/gid/mode of rewritten records
  and gives new files the registry directory owner; `--owner=USER[:GROUP]` overrides.
- **Oversized body is a reject, not a ban** (2.3.0) — a text body above `waf.max_body_bytes` is
  answered with `413 Payload Too Large` (`X-WAF: rejected`) naming the configured limit and never
  writes a `PHPFSC BAN` line, so one large attachment can no longer take a white IP offline.
  Multipart uploads are not size-checked by the WAF: their limit belongs to nginx and PHP.
- **Registry of rejected forms** (2.2.0) — `RejectedStore` and `bin/rejected-forms` keep a blocked
  submission (masked unless `--reveal`) so it can be triaged, replayed on the same host or purged.
- **Cyrillic requirement for names** (`language.require_cyrillic`, 2.1.2) — an opt-in rule, disabled by
  default: configured name fields must contain a Cyrillic letter, a Latin-only name scores `missing_score`
  (60 where it should block), and e-mail, company and free-text fields are never checked unless
  named explicitly in `language.fields` (2.4).
- **Fail2Ban bridge** — every hard-spam verdict and every escalating WAF block appends one timestamped
  `PHPFSC BAN ip=…` line to a per-site log, ready for a Fail2Ban filter and jail.
- **Application auto-ban** — the `autoban` check rejects an IP before any other check after N hard
  events inside a window.
- **AbuseIPDB `threshold = 100`** deployment guidance: only IPs whose confidence score is exactly
  100 are treated as spam by the reference deployments (the library default stays 90).

## Start here

| Step | Page | Why |
|---|---|---|
| 1 | [Installation](01-Installation) | requirements, Composer or a plain copy, verification |
| 2 | [Quick Start](02-Quick-Start) | one protected form, the CLI probe and the HTTP endpoint |
| 3 | [Configuration](03-Configuration) | defaults, per-form overrides, storage and logging |

## Protection

| Topic | Page | What it covers |
|---|---|---|
| Checks | [Checks](04-Checks) | the 20 pipeline checks, scores, statuses, false positives, custom checks |
| HTTP firewall | [WAF](05-WAF) | the 9 request rules, monitor-to-block rollout, deployment, CLI bridge |
| Firewall bans | [Fail2Ban and Auto-Ban](06-Fail2Ban-And-AutoBan) | `PHPFSC BAN` lines, the jail, the application-level ban |

## Operations

| Task | Page | What it covers |
|---|---|---|
| Deploy next to a site | [Integration](07-Integration) | library, shared module, drop-in WAF, CLI bridges, HTTP endpoint |
| Upgrade a 1.x install | [Migration from 1.x](08-Migration-1-to-2) | kept contracts, moved classes, rollback, checklist |

## What this wiki is

A manual for the people who install and run the library. It is organised by task, not by source
file, and it does not repeat the README. Numbers are quoted together with the repository document
and section they come from; when a page and the source disagree, the source wins and the mismatch
is worth a bug report.

The upstream documents remain authoritative:

| Document | Contents |
|---|---|
| [README.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/README.md) | overview, feature table, default scores |
| [AGENTS.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/AGENTS.md) | non-interactive operational contract |
| [docs/CONFIG.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/CONFIG.md) | full configuration tree |
| [docs/CHECKS.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/CHECKS.md) | check semantics and false positives |
| [docs/WAF.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/WAF.md) | threat model, rules matrix, rollout |
| [docs/INTEGRATION.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/INTEGRATION.md) | wiring guide (also available in Russian) |
| [docs/MIGRATION-1-to-2.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/MIGRATION-1-to-2.md) | 1.x compatibility and rollback |
| [SECURITY.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/SECURITY.md) | security model, network egress, secrets |
| [docs/security-audit-2026-12.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/docs/security-audit-2026-12.md) | 2026-12 audit, PHP-Shield cross-check, residual backlog |
| [CHANGELOG.md](https://github.com/paulmann/PHP-Form-Spam-Checker/blob/main/CHANGELOG.md) | release notes |

## Project links

- [Repository](https://github.com/paulmann/PHP-Form-Spam-Checker)
- [Releases](https://github.com/paulmann/PHP-Form-Spam-Checker/releases)
- [Issues](https://github.com/paulmann/PHP-Form-Spam-Checker/issues)
- [Security advisories](https://github.com/paulmann/PHP-Form-Spam-Checker/security/advisories)
- License: MIT (`LICENSE`, `composer.json`)

## Next

Begin with [Installation](01-Installation), or go straight to [Quick Start](02-Quick-Start) if the
library is already present.
