# PHP Form Spam Checker 2.6.2

> **Lesen auf:** [English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · Deutsch · [中文](README.zh.md) · [हिन्दी](README.hi.md)

**Eine geschichtete, abhängigkeitsfreie Anti-Spam-Pipeline und HTTP-Firewall für
jedes PHP-Formular.** Zuerst laufen lokale Heuristiken, dann Verhaltenssignale,
IP-Reputation, DNS-Blocklisten, die Authentifizierung von Mail-Domains und ein
Bayes-Klassifikator — und auf Wunsch prüft eine WAF die gesamte HTTP-Anfrage.
Kein Captcha, keine Composer-Abhängigkeiten zur Laufzeit, und jeder Befund trägt
Belege: welche Prüfungen ausgelöst haben, mit welchen Punktwerten und warum.

[![CI](https://github.com/paulmann/PHP-Form-Spam-Checker/actions/workflows/ci.yml/badge.svg)](https://github.com/paulmann/PHP-Form-Spam-Checker/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/paulmann/PHP-Form-Spam-Checker?label=release&sort=semver)](https://github.com/paulmann/PHP-Form-Spam-Checker/releases)
[![PHP](https://img.shields.io/badge/PHP-8.5-8892bf.svg)](https://php.net/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

<img src="https://github.com/paulmann/PHP-Form-Spam-Checker/raw/main/assets/social-preview.png" alt="PHP Form Spam Checker - layered anti-spam pipeline and HTTP firewall for PHP forms" width="100%">

[**Wiki**](https://github.com/paulmann/PHP-Form-Spam-Checker/wiki) · [**Dokumentation**](https://github.com/paulmann/PHP-Form-Spam-Checker/tree/main/docs) · [**Veröffentlichungen**](https://github.com/paulmann/PHP-Form-Spam-Checker/releases) · [**Änderungsprotokoll**](CHANGELOG.md) · [**Probleme**](https://github.com/paulmann/PHP-Form-Spam-Checker/issues) · [**Sicherheit**](SECURITY.md) · [**Für Agenten**](AGENTS.md) · [**Russische Version**](README.ru.md)

> **Dokumentationsstatus.** Die Zahlen in dieser README wurden am 2026-12-26 aus
> dem Repository-Baum gemessen (Version 2.6.2); der Befehl, der jede Zahl erzeugt
> hat, steht daneben. Ausführliche Leitfäden liegen im
> [Wiki](https://github.com/paulmann/PHP-Form-Spam-Checker/wiki) und in `docs/`;
> der nicht-interaktive Vertrag für Agenten ist [`AGENTS.md`](AGENTS.md).

---

## Inhalt

- [Was sich in 2.6.2 geändert hat](#was-sich-in-262-geändert-hat)
- [Was sich in 2.6.1 geändert hat](#was-sich-in-261-geändert-hat)
- [Was sich in 2.6.0 geändert hat](#was-sich-in-260-geändert-hat)
- [Was sich in 2.5.0 geändert hat](#was-sich-in-250-geändert-hat)
- [Was sich in 2.4.0 geändert hat](#was-sich-in-240-geändert-hat)
- [Was sich in 2.3.0 geändert hat](#was-sich-in-230-geändert-hat)
- [Was sich in 2.2.0 geändert hat](#was-sich-in-220-geändert-hat)
- [Was sich in 2.1.2 geändert hat](#was-sich-in-212-geändert-hat)
- [Was sich in 2.1 geändert hat](#was-sich-in-21-geändert-hat)
- [Was sich in 2.0 geändert hat](#was-sich-in-20-geändert-hat)
- [Der Schutzzyklus](#der-schutzzyklus)
- [Prüfmodule und Standardwerte](#prüfmodule-und-standardwerte)
- [In Zahlen](#in-zahlen)
- [Anforderungen](#anforderungen)
- [Installation](#installation)
- [Schnellstart: einfaches PHP-Formular](#schnellstart-einfaches-php-formular)
- [WAF (HTTP-Firewall)](#waf-http-firewall)
- [AbuseIPDB einrichten](#abuseipdb-einrichten)
- [Fail2Ban und automatisches Sperren](#fail2ban-und-automatisches-sperren)
- [DNSBL, SPF, DMARC, DKIM](#dnsbl-spf-dmarc-dkim)
- [Bayes-Klassifikator](#bayes-klassifikator)
- [Verhaltensschicht](#verhaltensschicht)
- [Integrationsmodi](#integrationsmodi)
- [Kurzreferenz zur Konfiguration](#kurzreferenz-zur-konfiguration)
- [Qualitätsgates](#qualitätsgates)
- [Tests](#tests)
- [Migration und Kompatibilität](#migration-und-kompatibilität)
- [Sicherheit](#sicherheit)
- [Dokumentationsindex](#dokumentationsindex)
- [Hilf dem Projekt — durch Belege, nicht durch Engagement](#hilf-dem-projekt--durch-belege-nicht-durch-engagement)
- [Lizenz](#lizenz)

---

## Was sich in 2.6.2 geändert hat

2.6.2 ist ein Härtungspatch, der den OCR-/Static-Analysis-Audit schließt, ohne
die öffentliche API zu ändern.

- **Ausfallsichere Brücken.** CLI-Brücken und der HTTP-Endpunkt halten ihren
  JSON- und Exit-Code-Vertrag bei Bootstrap-Fehlern; Integrations-Guards fallen
  offen aus oder bleiben idempotent; der PSR-4-Autoloader prüft Klassennamen und
  behält seinen Fallback.
- **WAF-Parität.** `waf.mode`, `waf_skip`, `waf_match` und `waf_*`-Overrides auf
  oberster Ebene der Site-Konfiguration gelten einheitlich; Verdict- und
  Finding-Invarianten werden durchgesetzt.
- **Ein- und Ausgabe-Härtung.** Replay lehnt unvollständige Uploads und
  Schema-/Portwechsel ab; der Rejected-Store entfernt Upload-Kopien beim Purge,
  weist ungültige IDs ab und hasht den Rohtext; Logs, Terminal-Ausgabe und
  Endpoint-Evidence werden bereinigt.
- **Bypass- und DoS-Fixes.** Tokenizer, Textnormalisierung, Sprachpolitik,
  SPF-Auswertung, Storage, Bayes-Persistenz und die Checks begrenzen und
  validieren ihre Eingaben; der Dateispeicher hält sein festes Fenster und
  sperrt die GC.
- **Dokumentation und Werkzeuge.** Anker und TOC korrigiert; `coverage-gate.php`
  liest Clover-Metriken korrekt.

Die vollständige Liste steht in [CHANGELOG.md](CHANGELOG.md).

## Was sich in 2.6.1 geändert hat

2.6.1 ist ein Sicherheitsrelease, das den externen Audit von 2.6.0 schließt
(41 Befunde: 6 High, 15 Medium, 20 Low) und die anwendbaren Klassen aus dem
PHP-Shield-Selbstaudit.

- **Host- und Konfigurationssicherheit.** `SiteConfig` validiert den Host als
  DNS-Namen, leitet ungültige Hosts auf `default.php` um und verlässt
  `config/sites` nicht; Replay-Ziele werden am kanonischen Site-Host geprüft,
  nicht am Request-Host.
- **Eingaben sind sichtbar.** Array-Felder werden zusammengefaltet und bewertet
  (`fields.array_penalty`, Standard 10); SQL/XSS prüfen jedes Feld; übergroße
  Requests erhalten `fields.oversized_penalty` (30); der Gesamttext ist auf
  128 KiB begrenzt.
- **Vertrauenswürdiger Kontext.** Die HTTP-Bridge ignoriert
  `context.ip`/`context.now`, sofern `endpoint.trust_client_ip`/
  `trust_client_time` nicht explizit aktiviert sind; `form` wird validiert;
  `rate_limit.per_form` ist standardmäßig false; `X-Forwarded-For` nutzt den
  rechten nicht vertrauenswürdigen Hop (`ip.xff_position`, Standard `rightmost`).
- **Dekodierung und Replay.** Die WAF dekodiert JSON-Escapes und HTML-Entities;
  Skip/Match normalisiert die URI; SQL/XSS prüfen URL-dekodierte Varianten;
  Replay entfernt CRLF aus Headern und Multipart-MIME-Typen; CLI-Ausgaben werden
  bereinigt.
- **Secrets und Zustand.** `CHANGE-ME`/`demo-secret`/`your-secret` sind
  Konfigurationsfehler; Zustandsverzeichnisse werden `0700` mit Besitzer-/
  Rechte- und Symlink-Prüfung angelegt; `config/spam-checker.example.php`
  enthält kein Fallback-Secret mehr.
- **Dokumentation.** Auditbericht und Rest-Backlog:
  [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md);
  Standardwerte: [docs/CONFIG.md](docs/CONFIG.md).

Siehe [CHANGELOG.md](CHANGELOG.md) und [SECURITY.md](SECURITY.md).

## Was sich in 2.6.0 geändert hat

2.6.0 ist ein Sicherheitsrelease: die HTTP-Bridge ist fail-closed, Client-IPs
lassen sich nicht mehr über Proxy-Header fälschen, schwache Secrets werden
gemeldet und die JS-Challenge ist nonce-gebunden.

- **Fail-closed-Endpoint.** `endpoint.require_key` (Standard `true`) lässt
  `public/check.php` `503` antworten, wenn `endpoint.key` leer ist; einen
  64-Hex-Schlüssel aus `bin2hex(random_bytes(32))` setzen oder
  `require_key = false` nur für einen vertrauenswürdigen lokalen Endpoint.
  Neue IP-Rate-Limitierung (`endpoint.rate_limit`, 30 pro 60 s, vor der
  Authentifizierung, `429` + `Retry-After`), Body 64 KiB, 100 Felder,
  50 Kontext-Header.
- **Nur vertrauenswürdige Proxys.** `X-Forwarded-For`, `X-Real-IP` und
  `CF-Connecting-IP` werden ignoriert, es sei denn `REMOTE_ADDR` steht in
  `ip.trusted_proxies` (IPv4/IPv6-CIDR). Leere Liste = `REMOTE_ADDR` ist immer
  der Client.
- **Secret-Stärke.** Secrets unter 32 Zeichen und der Platzhalter `CHANGE-ME`
  werden von `bin/spam-doctor` und `error_log()` gemeldet; erzeugen mit
  `bin2hex(random_bytes(32))`.
- **JS-Challenge v2.** Die Challenge leitet sich aus `formId|timestamp|nonce`
  ab; Version-1-Tokens bleiben bis zum Ablauf gültig.
- **Härtung.** Interne Fehlerdetails bleiben im Log (generisches 500),
  ungültiges JSON → generisches 400, `JSON_INVALID_UTF8_SUBSTITUTE`,
  PHP-Anforderung 8.5.14.

Siehe [CHANGELOG.md](CHANGELOG.md) und [SECURITY.md](SECURITY.md).

## Was sich in 2.5.0 geändert hat

2.5 behebt ein False Positive, das echte Registrierungen ablehnte: Browser und
Passwort-Manager füllten die versteckten Honeypot-Felder mit der E-Mail-Adresse
des Besuchers (level2.ru, 19.12.2026).

- **Dynamischer Honeypot über das gemeinsame Secret.** `Honeypot::secret()`
  fällt auf `time_trap.secret` zurück (dokumentiert seit 2.0, im Code aber —
  anders als bei `JsChallenge` — nie umgesetzt). Eine Site, die Time-Trap-Token
  signiert, bekommt jetzt standardmäßig das rotierende Feld `_hp_<12 hex>` und
  die aktive Prüfung `dynamic_honeypot`; die statische Liste wird nur bei
  deaktiviertem dynamischem Modus oder ohne Secret gerendert.
- **Fallen werden nicht mehr gerendert.** `website` verließ die standardmäßig
  gerenderten `honeypot.fields` (`['_fs_hp']`) und wanderte in die neue
  reine Server-Liste `honeypot.traps` (`['website']`): Wer sie postet, erhält
  weiterhin harten Spam, aber kein Formular rendert diesen Autofill-Magneten
  noch. Im statischen Modus rendert `FormProtector` `behavioral.honeypot.static`
  (oder `honeypot.fields`) — passend zur Prüfung.
- **Autofill-Echo-Schutz.** `honeypot.autofill_guard` (Standard `true`)
  ignoriert einen gefüllten Honeypot, dessen Wert einen echten Feldwert
  dupliziert (die autofilled E-Mail, Groß-/Kleinschreibung egal, ab 3 Zeichen):
  Grund `honeypot value duplicates field "email" (autofill ignored)`. `false`
  stellt das blinde Urteil wieder her.
- **Markup.** Honeypot-Inputs tragen Autofill-Opt-outs (`data-lpignore`,
  `data-1p-ignore`, `data-bwignore`, `data-form-type="other"`,
  `autocapitalize="off"`, `spellcheck="false"`).

Siehe [docs/CHECKS.md](docs/CHECKS.md) und [CHANGELOG.md](CHANGELOG.md).

## Was sich in 2.4.0 geändert hat

2.4 macht die Integration einstellbar: Sprachregeln pro Feld, Host-Aliase und
Diagnose — ohne eine 2.3.0-Konfiguration zu brechen.

- **Sprachregeln pro Feld.** `language.fields` akzeptiert eine Map `Feld => Regeln`:
  jedes Feld — auch freier Text `message` — hat eigene `require_cyrillic`,
  `min_letters`, `missing_score` und optional `min_cyrillic_ratio`.
  `language.exclude` nimmt ein Feld aus beiden Sprachsignalen,
  `language.mixed_script.fields` / `exclude` begrenzen die Mixed-Script-Prüfung,
  und die `evidence` nennt Feld, Buchstaben-, Kyrillisch-Zahl und Anteil. Die
  alte Listenform bleibt gültig; ungültige Werte werden protokolliert, die Regel
  fällt weg oder wird korrigiert (fail-open).
- **Host-Aliase.** Eine Site-Konfiguration kann weitere Hosts nennen:
  `'site' => 'example.ru', 'aliases' => ['www.example.ru']` (oder `'hosts'`).
  `FormGuard` und `WafGuard` finden dieselbe Konfiguration für jeden Host, die
  explizite Datei `<host>.php` bleibt vorrangig, und das kanonische `site` steuert
  weiter Storage, Logs und die Registry der abgelehnten Formulare.
- **`bin/spam-doctor`.** Diagnose ohne Traffic: unbekannte Schlüssel, ungültige
  Werte, die gewählte Konfigurationsdatei, `mode`/`form`/`response`/`match`/`skip`,
  aktive Prüfungen mit Feldern, den endgültigen `language`-Filter und den Zugriff
  auf Storage, Log, Cache, Fail2Ban-Log und rejected (`--user` prüft als
  PHP-FPM-Benutzer; `--json` für Maschinen; Exit 0/1/2).
- **Dateieigentümer der Registry.** `bin/rejected-forms` behält uid/gid/mode
  neu geschriebener Datensätze und gibt neuen Dateien den Eigentümer des
  Registry-Verzeichnisses — ein als root gestartetes CLI hinterlässt keine
  root-eigenen `0600`-Dateien mehr, die der Site-Benutzer nicht lesen kann;
  `--owner=USER[:GROUP]` überschreibt das.
- **Feldauswahl für Textprüfungen.** `keywords`, `links`, `length` und
  `repetition` akzeptieren `fields` (Liste oder `{include, exclude}`) und
  `exclude`; `page_url` lässt sich nur aus der Link-Prüfung entfernen.
- **AJAX- und Redirect-Antworten.** `response = auto` wertet `X-Requested-With:
  XMLHttpRequest` als AJAX und antwortet JSON; `response = redirect` beantwortet
  ein blockiertes Nicht-JS-Formular mit `303` auf ein lokales `location`
  (optional `status` und `flag`).
- **Rezept für statische HTML-Formulare** (`examples/static-form/` + Docs):
  welche Prüfungen ohne PHP-gerenderte Felder arbeiten, welche aus bleiben, und
  wie man die Antwort wählt.

Siehe [CHANGELOG.md](CHANGELOG.md) und [docs/INTEGRATION.md](docs/INTEGRATION.md).

## Was sich in 2.3.0 geändert hat

2.3 trennt **Missbrauch** von einer **technischen Ablehnung**: eine Anfrage, die
die WAF nicht scannen kann, wird abgelehnt, aber nicht gesperrt.

- **Ein zu großer Body sperrt den Client nicht mehr.** Die Regel `protocol`
  wertete einen Body über `waf.max_body_bytes` als harten Befund, und der Guard
  meldete jede harte Blockierung an Fail2Ban — ein 3-MB-Anhang an ein Formular
  mit 1 MiB WAF-Budget sperrte die weiße IP für einen Tag. Jetzt
  antwortet der Guard mit `413 Payload Too Large`, nennt das konfigurierte Limit
  in der Meldung, setzt `X-WAF: rejected` und schreibt keine `PHPFSC BAN`-Zeile.
- **Der Unterschied steckt in Befund und Urteil.** `WafFinding::$escalate`
  (Standard `true`) markiert einen Befund als meldbar; nur eskalierende Befunde
  erreichen Fail2Ban oder das automatische Sperren, und
  `WafVerdict::escalates()` / `WafVerdict::isReject()` zeigen dasselbe auf
  Urteilsebene. `WafFinding::$code` benennt die Art der Ablehnung — hier
  `WafFinding::CODE_BODY_TOO_LARGE`.
- **Multipart-Uploads prüft die WAF nicht auf Größe.** Dateibytes wurden nie per
  Signatur gescannt; `waf.max_body_bytes` bleibt ein Budget für den Text, den die
  Inhaltsregeln lesen (1–4 MiB genügen). Das Transportlimit gehört nginx
  `client_max_body_size` und PHP `post_max_size` / `upload_max_filesize`.
- **Die Limits haben eine dokumentierte Reihenfolge:** nginx
  `client_max_body_size` ≥ PHP `post_max_size` > `upload_max_filesize`, und das
  WAF-Budget bleibt klein, weil es nur den gescannten Text begrenzt. Die Tabelle
  „wer was ablehnt“ steht in
  [docs/WAF.md](docs/WAF.md#size-limits--who-rejects-what).

Siehe [docs/WAF.md](docs/WAF.md) und [CHANGELOG.md](CHANGELOG.md).

## Was sich in 2.2.0 geändert hat

2.2 ergänzt das **Register abgelehnter (nicht gesendeter) Formulare**: Eine
blockierte Einsendung geht nicht mehr verloren.

- **`RejectedStore`** speichert die vollständige Einsendung — POST-Felder ohne
  Trim (Arrays bleiben erhalten), Upload-Metadaten, Urteil und Gründe — **bevor**
  der Guard mit einer Blockade antwortet (Form-Guard im Modus `enforce`;
  WAF-Block; opt-in „suspicious“).
- **`bin/rejected-forms`** listet, zeigt (maskiert, `--reveal` für personenbezogene
  Daten), spielt ab (standardmäßig Dry-Run, nur gleicher Host, überträgt nie
  Cookies oder Secrets), ignoriert und löscht Datensätze; `--json` für Maschinen.
- Der Speicher ist getrennt vom Urteils-Log: `var/rejected/<site>`, `0700`/`0600`,
  `.htaccess`-Deny, begrenzt durch `rejected.retention_days`,
  `max_records_per_site` und `max_bytes_per_record`. Fail-open: Ein Registry-Fehler
  ändert nie ein Urteil.
- Replay ist ausdrücklich: `--confirm` ist Pflicht, ein fehlender gespeicherter
  Upload verweigert das Replay statt eine unvollständige Anfrage zu senden, und
  `--allow-host-change` wird nie impliziert.

Siehe [docs/REJECTED-FORMS.md](docs/REJECTED-FORMS.md) und [CHANGELOG.md](CHANGELOG.md).
## Was sich in 2.1.2 geändert hat

2.1.2 ergänzt eine **optionale** Sprachprüfung für russischsprachige Formulare; sie
ist standardmäßig aus und wird pro Site nur dort eingeschaltet, wo sie erwünscht ist:

- **Kyrillische Pflicht für Namen** (`language.require_cyrillic`): Die
  konfigurierten namensartigen Felder (`name`, `fio`, `first_name`, `last_name`,
  `surname`, `имя`, `фамилия`, `фио`, …; verglichen ohne Rücksicht auf Groß-/
  Kleinschreibung und Trennzeichen) müssen mindestens einen kyrillischen
  Buchstaben enthalten. Ein Wert mit Buchstaben, aber ohne Kyrillisch, addiert
  `language.missing_score` Punkte — standardmäßig `40`, sonst `60`, wo ein rein
  lateinischer Name allein die Spam-Schwelle erreichen soll; `missing_score = 40`
  hält ihn bei „verdächtig“. E-Mail-, Firmen- und Freitextfelder werden nie
  geprüft, `language.fields` / `min_letters` / `max_score` justieren die Regel.
- **Standardmäßig deaktiviert:** `language.enabled` und `language.require_cyrillic`
  sind `false`, und die mitgelieferten Beispielkonfigurationen lassen sie aus.
  Aktivieren Sie die Regel in der Konfiguration der Site, nicht in den Vorgaben.

Siehe [CHANGELOG.md](CHANGELOG.md) und die Schlüssel `language.*` in
[docs/CONFIG.md](docs/CONFIG.md).

## Was sich in 2.1 geändert hat

2.1 ergänzt die Firewall-Brücke und die Härtung für den Betrieb auf 2.0:

- **AbuseIPDB** mit `threshold = 100` in den Referenzkonfigurationen für den
  Betrieb (nur IPs mit exakt 100 Konfidenz werden blockiert); 6 h Cache,
  Fail-open, Circuit Breaker, Kontingent in den Belegen sichtbar.
- **Fail2Ban-Brücke** — jeder harte Spam-Befund und jede WAF-Blockierung hängt eine
  zeitgestempelte Zeile `PHPFSC BAN ip=…` an ein Log pro Site; die Jail sperrt die
  IP in der Firewall (nur HTTP/HTTPS) mit `maxretry = 1`.
- **Automatisches Sperren in der Anwendung** — Prüfung `autoban`: Nach N harten
  Ereignissen in einem Fenster wird die IP für die konfigurierte TTL vor jeder anderen Prüfung abgewiesen.
- `CurlClient` verwendet nicht mehr das veraltete `curl_close()` (PHP 8.5).

Siehe [CHANGELOG.md](CHANGELOG.md) und [docs/WAF.md#fail2ban](docs/WAF.md#fail2ban).

## Was sich in 2.0 geändert hat

2.0 ist eine Neufassung der Interna mit einer expliziten Pipeline, vier neuen
Schutzschichten und einer WAF. Die Integrationsfläche, die bestehende 1.x-Sites
nutzen, bleibt erhalten — `SpamChecker`, `FormProtector`, `FormGuard`,
`bin/spam-check`, `public/check.php` und `config/sites/<host>.php` behalten ihre
Verträge. Für die meisten Installationen ist das Upgrade Konfiguration, kein Code.

| | 1.x | 2.0 |
|---|---|---|
| Pipeline | ein Prüfer, der 12 Prüfungen bündelt | geordnete `SpamPipeline`, früher Abbruch bei hartem Spam |
| Verhalten | statischer Honeypot + Zeitfalle | + **dynamischer Honeypot** (stündliche HMAC-Namen) und **JS-Challenge** |
| Netzwerk | keine | **AbuseIPDB**, **DNSBL** (optional, Fail-open) |
| Mail-Domains | syntaktische E-Mail-Prüfung | + **SPF**, **DMARC** als Vertrauenssignale der Domain |
| Maschinelles Lernen | keine | **Bayes-Klassifikator** mit `bin/spam-train` |
| HTTP-Firewall | keine | **WAF**: 9 Regeln, `off`/`monitor`/`block`, Drop-in `auto_prepend` |
| Belege | Liste von Gründen | pro Prüfung `status`, `score`, `reason`, strukturierte `evidence` |
| CLI | `bin/spam-check` | + `bin/waf-check`, + `bin/spam-train` |
| Qualitätsgates | PHPUnit + `php -l` | CS Fixer, PHPStan `max`, Psalm-Taint, Coverage-Gate, CI |

Alle Details und die Breaking Changes (entfernte interne Klassen, Vokabular der
Prüfstatus): [docs/MIGRATION-1-to-2.md](docs/MIGRATION-1-to-2.md).

## Der Schutzzyklus

```mermaid
flowchart TD
    A[HTTP-Anfrage] --> B{WAF aktiviert?}
    B -- ja --> C[WAF-Regeln: Methode, URI,<br/>Query, Felder, Cookies,<br/>Header, Body]
    C -- blockiert --> Z[403 / Monitor: nur Log]
    C -- weiter --> D[Formular-Absendung]
    B -- nein --> D
    D --> E[Verhalten:<br/>dynamischer Honeypot · Zeitfalle · JS-Challenge]
    E --> F[Lokale Heuristiken:<br/>UA · Rate Limit · Länge · SQLi ·<br/>XSS · Links · Schlüsselwörter · E-Mail ·<br/>Wiederholung · Sprache]
    F --> G[Netzwerk-Reputation:<br/>AbuseIPDB · DNSBL]
    G --> H[Mail-Domain-Authentifizierung:<br/>SPF · DMARC]
    H --> I[Bayes-Klassifikator]
    I --> J[Aggregieren: harte Befunde +<br/>gedeckelte Punktzahl gegen Schwellen]
    J --> K{Sauber / Verdächtig / Spam}
```

Günstige Prüfungen laufen zuerst. `pipeline.stop_on_spam` (Standard `true`) beendet
den Lauf beim ersten harten Spam-Befund, was AbuseIPDB-Kontingent und DNS-Abfragen
spart. Eine Prüfung, die eine Ausnahme wirft, wird als `error` erfasst und ist Fail-open.

## Prüfmodule und Standardwerte

Alle Punktwerte liegen bei 0–100; `spam` ist ein harter Befund, der die Summe ignoriert.

| Schicht | Prüfung | Standard | Punkte / Wirkung |
|---|---|---|---|
| Verhalten | `honeypot` | an | ausgefülltes verstecktes/Fallen-Feld → **Spam** 100; ein Wert, der ein echtes Feld dupliziert, wird ignoriert (Autofill-Schutz 2.5) |
| Verhalten | `dynamic_honeypot` | an, wenn ein Geheimnis mit ≥16 Zeichen gesetzt ist (Fallback `time_trap.secret`) | ausgefüllt → **Spam** 100 (Autofill-Duplikat ignoriert); keines der erwarteten Felder gesendet → 10 |
| Verhalten | `time_trap` | aus (braucht ein gerendertes Geheimnis) | zu schnell / gefälscht → Spam 80; fehlend / abgelaufen → 30 |
| Verhalten | `js_challenge` | aus | Antwort fehlt/ungültig → 15 (nie hart) |
| Identität | `user_agent` | an | leerer UA → 40; Werkzeug-/Marker-UA → **Spam** 100 |
| Volumen | `rate_limit` | an, 8 / 900 s | überschritten → **Spam** 100 |
| Firewall | `autoban` | aus (Referenzkonfigurationen: an) | gesperrte IP → **Spam** 100, vor jeder anderen Prüfung |
| Nutzlast | `length` | an, max. 5000 | lang → 30; > 20000 oder Steuerzeichen → **Spam** 100 |
| Injection | `sql_injection` | an | starke Signatur → **Spam** 100; schwach → 40 |
| Injection | `xss` | an | Script/Handler → **Spam** 100; kodiert → 45 |
| Inhalt | `links` | an, max. 2 | zusätzlicher Link 15; Shortener 35; verschleiert 25 |
| Inhalt | `keywords` | an | 12 pro Treffer, max. 90 |
| Kontakt | `email` | an | ungültig 40; Wegwerfadresse 70 |
| Inhalt | `repetition` | an | Wiederholungen → 25, max. 60 |
| Inhalt | `language` | aus (pro Site optional) | gemischte Schriften → 20, max. 40 (Cap); `require_cyrillic` pro Feld (2.4: Feld => Regeln, optional `min_cyrillic_ratio`); ohne Kyrillisch addiert das Feld sein `missing_score` (40; 60 = Spam) |
| Netzwerk | `abuseipdb` | aus | Konfidenz ≥ 90 → **Spam** (Punkte = Konfidenz) |
| Netzwerk | `dnsbl` | aus | Listung → **Spam** 100 |
| Domain | `spf` | aus | keine nutzbare Policy → 10 |
| Domain | `dmarc` | aus | fehlt → 10; `p=none` → 5 |
| Modell | `bayes` | aus | `P(spam) ≥ 0.92` → Punkte = `P × 100` (standardmäßig verdächtig) |

Die Konfiguration `dkim` ist für eine spätere Prüfung reserviert und noch nicht in
der Pipeline — siehe [docs/CHECKS.md](docs/CHECKS.md#dkim).

## In Zahlen

Gemessen aus dem Repository-Baum am 2026-12-26 beim Commit `2631aa5`; zu jeder
Zahl steht der Befehl, der sie erzeugt hat.

| Fläche | Anzahl | Gemessen aus |
|---|---|---|
| PHP-Quelldateien / Zeilen | 107 / 21,761 | `find src -name '*.php'` und `wc -l` über `src/` |
| Prüfungen in der Pipeline | 20 | Dateien in `src/Check/` ohne `SpamCheckInterface.php` |
| WAF-Regeln | 9 | Dateien in `src/Waf/Rules/` |
| Testmethoden | 771 | `public function test`-Deklarationen unter `tests/` |
| Testsuite | 775 Tests / 3,204 Assertions | `php vendor/bin/phpunit` am 2026-12-26 (PHPUnit 13.4.5) |
| Englische Dokumentationsseiten | 8 | `docs/*.md` ohne `*.ru.md` |
| Composer-Abhängigkeiten zur Laufzeit | 0 | `require` in `composer.json` (nur PHP-Erweiterungen) |
| Unterstütztes PHP | 8.5.14+ | `require.php` in `composer.json`; CI-Matrix `8.5.14` |

## Anforderungen

- PHP **8.5.14** (`>=8.5.14`; CI läuft mit 8.5.14)
- `ext-mbstring`, `ext-json`; `ext-curl` nur, wenn der mitgelieferte
  HTTP-Client genutzt wird (AbuseIPDB)
- Keine Composer-Abhängigkeiten zur Laufzeit

## Installation

### Composer

```bash
composer require paulmann/php-form-spam-checker
```

### Einfaches Kopieren

Kopieren Sie das Repository an einen für PHP lesbaren Ort und binden Sie `autoload.php` ein:

```php
require '/var/www/lib/PHP-Form-Spam-Checker/autoload.php';
```

Das mitgelieferte `autoload.php` funktioniert mit und ohne `vendor/`.

## Schnellstart: einfaches PHP-Formular

```php
<?php
declare(strict_types=1);

use FormSpamChecker\Config;
use FormSpamChecker\Context;
use FormSpamChecker\FormProtector;
use FormSpamChecker\SpamChecker;

require __DIR__ . '/vendor/autoload.php';

$config = Config::fromFile(__DIR__ . '/config/spam-checker.php');
$checker = new SpamChecker($config);
$protector = new FormProtector($checker, $config);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $verdict = $protector->verify($_POST, 'contact', Context::fromGlobals());

    if ($verdict->isSpam()) {
        http_response_code(400);
        exit('Заявка отклонена антиспам-проверкой.');
    }

    // ... die E-Mail senden
}
?>
<form method="post">
    <?= $protector->fields('contact') /* Honeypot + signiertes Token + JS-Challenge */ ?>
    <input name="email" type="email" required>
    <textarea name="message" required></textarea>
    <button type="submit">Отправить</button>
</form>
```

Demo starten: `php -S 127.0.0.1:8080 examples/plain-form.php`
([examples/plain-form.php](examples/plain-form.php)).

## WAF (HTTP-Firewall)

Die WAF prüft jede HTTP-Anfrage vor der Anwendung: Methode, URI, Query,
Formularfelder, Cookies, Header und den rohen Body. Sie ist **standardmäßig aus**.

| Modus | Verhalten |
|---|---|
| `off` | nichts wird geprüft |
| `monitor` | Befund wird berechnet und protokolliert; jede Anfrage geht durch |
| `block` | eine blockierte Anfrage wird beantwortet (`403` standardmäßig, `X-WAF: blocked`); ein Body über `waf.max_body_bytes` ist eine Ablehnung mit `413` (`X-WAF: rejected`), keine Sperre |

```php
// config/spam.php
'waf' => [
    'enabled' => true,
    'mode' => 'monitor',         // hier starten, nach dem Review auf block umstellen
    'block_status' => 403,
    'max_body_bytes' => 1048576,
    'rules' => [
        'sql_injection' => true,
        'xss' => true,
        'path_traversal' => true,
        'command_injection' => true,
        'scanner' => true,
        'header_injection' => true,
        'protocol' => true,
        'ip_reputation' => false, // braucht eine injizierte Reputationsprüfung
        'rate_limit' => false,    // braucht injizierten Speicher
    ],
],
```

Als Drop-in installieren. Wählen Sie das Include, das zur Site passt — `guard.php`
führt die WAF bereits zuerst aus, wenn `waf.enabled` gesetzt ist; laden Sie nicht beide:

```php
// Site mit Formular-Guard: zuerst die WAF, dann die Formular-Pipeline
require '/var/www/lib/PHP-Form-Spam-Checker/integrations/guard.php';

// Site ohne Formular-Guard: nur die Firewall
require '/var/www/lib/PHP-Form-Spam-Checker/integrations/waf.php';
```

…oder global für einen PHP-FPM-Pool:

```ini
; nur die Firewall
php_admin_value[auto_prepend_file] = /var/www/lib/PHP-Form-Spam-Checker/integrations/waf.php
```

In einem Pool, der auch den Formular-Guard nutzt, zeigen Sie `auto_prepend_file`
stattdessen auf `integrations/auto-prepend.php`: Die Datei führt die WAF-Schicht
unabhängig vom alten `auto`-Flag aus und schaltet die Formular-Pipeline über dieses Flag.

Die Konfiguration pro Site ist dieselbe Datei `config/sites/<host>.php`, die auch
der Formular-Guard nutzt (Abschnitt `waf` in `config`, optional auf oberster Ebene
`waf_mode`, `waf_skip`, `waf_match`, `waf_response`). Die Standard-Ausnahmeliste
schützt `/admin`, `/login`, `/auth`, `/wp-admin`, `/bitrix/admin`, `/cpanel`; ein
explizites `waf_skip` ersetzt sie. Antwortcodes und -Bodies: `403` + JSON für
`Accept: application/json`, `X-Requested-With: XMLHttpRequest` oder `/api`-URIs,
sonst HTML, `silent` = HTTP 200 mit leerem Body; `response = redirect` (2.4)
beantwortet ein Nicht-JS-Formular mit `303` auf ein lokales `location`.

Für Nicht-PHP-Backends: `bin/waf-check` (`0` erlauben, `2` blockieren, `3` Fehler).
Vollständige Anleitung: [docs/WAF.md](docs/WAF.md).

## AbuseIPDB einrichten

1. Erstellen Sie einen Schlüssel auf <https://www.abuseipdb.com> → *API*.
2. Exportieren Sie ihn, committen Sie ihn nie:

```bash
export ABUSEIPDB_KEY='…'
```

3. Verweisen Sie in der Konfiguration auf die Umgebungsvariable:

```php
'abuseipdb' => [
    'enabled' => true,
    'api_key' => getenv('ABUSEIPDB_KEY') ?: '',
    'threshold' => 90,       // abuseConfidenceScore, ab dem es harter Spam wird
    'cache_ttl' => 21600,    // 6 h Cache pro IP: ein Burst kostet eine Abfrage
    'timeout' => 2.0,
    'max_age_days' => 30,    // Meldungen, die jünger als 30 Tage sind
    'fail_open' => true,     // ein Fehlschlag der Abfrage trägt nichts bei
    'circuit_breaker' => ['failures' => 3, 'cooldown' => 300],
],
```

Verhalten: private/Loopback-Adressen und fehlende Schlüssel lösen nie einen
Netzwerkaufruf aus (`uncertain`); ein Wert auf oder über `threshold` ist ein
harter Spam-Befund mit der Konfidenz als Punktzahl; `HTTP 429` speichert
`Retry-After` und wartet ab, ohne erneut zu versuchen; drei aufeinanderfolgende
Transport-/`5xx`-Fehler öffnen den Circuit Breaker für 5 Minuten; die erste
erfolgreiche HTTP-Antwort schließt ihn. Die Client-IP geht an AbuseIPDB — siehe [SECURITY.md](SECURITY.md#network-egress).

Lauffähiges Verdrahtungsbeispiel: [examples/abuseipdb.php](examples/abuseipdb.php).

## Fail2Ban und automatisches Sperren

Harte Spam-Befunde und WAF-Blockierungen bei Angriffsmerkmalen lassen sich an die
Firewall übergeben — eine technische Ablehnung (zu großer Body) wird nie gemeldet:

- `fail2ban.enabled` hängt pro Ereignis eine Zeile an `fail2ban.log_path`:
  `PHPFSC BAN ip=<ip> site=<host> form=<form> score=<n> reason=<token>`;
- ein Fail2Ban-Filter oder eine Jail ([docs/WAF.md](docs/WAF.md#fail2ban)) macht aus
  diesen Zeilen eine Firewall-Sperre (nur http/https);
- `autoban.enabled` ist der Rückfall auf Anwendungsebene: Nach
  `autoban.threshold` Ereignissen innerhalb von `autoban.window` wird die IP für
  `autoban.ttl` als gesperrt gespeichert, und die erste Prüfung der Pipeline
  (`autoban`) liefert harten SPAM, bevor eine andere Prüfung läuft.

Beide Schichten sind optional und Fail-open. Beispiel:

```php
'autoban' => ['enabled' => true, 'threshold' => 5, 'window' => 3600, 'ttl' => 86400],
'fail2ban' => [
    'enabled' => true,
    'log_path' => __DIR__ . '/../var/log/sites/' . $site . '.f2b.log',
    'site' => $site,
    'emit_on' => 'both',   // spam | waf | both
    'min_score' => 60,
],
```
Für einen konservativen Betrieb setzen Sie `'threshold' => 100`: Nur IPs, deren
AbuseIPDB-Konfidenz genau 100 beträgt, gelten als Spam (Bibliotheksvorgabe ist 90).
Die Referenzkonfiguration für den Betrieb nutzt 100.
## DNSBL, SPF, DMARC, DKIM

```php
'dnsbl' => [
    'enabled' => true,
    'zones' => ['zen.spamhaus.org', 'bl.spamcop.net'],
    'cache_ttl' => 3600,
    'timeout' => 2,
    'hit_score' => 100,      // eine Listung ist ein harter Befund
],
'spf'   => ['enabled' => true],   // fehlende/unbrauchbare Policy: 10
'dmarc' => ['enabled' => true],   // fehlt: 10, p=none: 5
'dkim'  => ['enabled' => false],  // reserviert: kein Prüfer in 2.0.0
```

`dnsbl` dreht die Client-IP um (IPv4 und IPv6 im Nibble-Format) und fragt die
konfigurierten Zonen ab; die erste Listung gewinnt. `spf`/`dmarc` stellen eine
**Domain-Frage** („Veröffentlicht die angegebene E-Mail-Domain eine nutzbare
Policy?“), keine Absenderfrage: Die IP eines Besuchers ist nicht der sendende
MTA, daher ist `fail` bei einer legitimen `gmail.com`-Adresse normal. Beide
liefern nur Punkte und nie einen harten Befund. Eine Listung wird vom Resolver zwischengespeichert.

## Bayes-Klassifikator

Standardmäßig aus; enthält sich, bis das Modell `min_documents` (20) Dokumente hat.

```bash
# aus Dateien trainieren: ein Dokument pro Zeile, Leerzeilen und "#"-Kommentare werden übersprungen
php bin/spam-train --config=/etc/spam.php \
    --ham=/etc/spam/ham.txt --spam=/etc/spam/spam.txt

# schnelle Inline-Prüfungen
php bin/spam-train --config=/etc/spam.php \
    --text-spam="casino bitcoin payday loan" \
    --text-ham="нужен отчёт по поверке прибора"

php bin/spam-train --config=/etc/spam.php --stats
php bin/spam-train --config=/etc/spam.php --reset
```

```php
'bayes' => [
    'enabled' => true,
    'storage_path' => '/var/lib/php-form-spam-checker/bayes',
    'threshold' => 0.92,     // P(spam), ab der bewertet wird
    'min_documents' => 20,   // darunter enthält sich das Modell
    'score_scale' => 100,    // Punkte = round(P * Skala)
    // 'hard' => false,      // true: ein Treffer wird ein harter Spam-Befund
],
```

Das Modell speichert **nur Token-Zählungen** — nie die Trainingsdokumente — und
liegt im konfigurierten Cache; `bayes.storage_path` bildet den Namensraum des
Modellschlüssels. Mit einem Datei-Cache liegt es unter
`<storage.path>/cache/<hash>.json`. Das Training läuft offline; nichts verlässt
den Rechner. Lauffähige Demo: [examples/bayes-train.php](examples/bayes-train.php).

## Verhaltensschicht

```php
'behavioral' => [
    'honeypot' => [
        'dynamic' => true,                 // Feldname wechselt stündlich
        'field_prefix' => '_hp_',
        'secret' => getenv('SPAM_CHECKER_SECRET') ?: '',   // >= 16 Zeichen
        'missing_score' => 10,             // keines der erwarteten Felder gesendet
    ],
    'js_challenge' => [
        'enabled' => false,
        'field' => '_js',
        'missing_score' => 15,             // Verdacht, nie harter Spam
    ],
],
```

- **Dynamischer Honeypot** — der Feldname ist
  `_hp_ + substr(hmac_sha256(secret, "formId|hourBucket"), 0, 12)`; die aktuelle
  und die vorige Stunde werden akzeptiert. Ein ausgefülltes Feld ist harter Spam;
  eine Einsendung ohne eines der beiden Felder ist verdächtig. Das Secret fällt
  auf `time_trap.secret` zurück, sodass eine Site mit signierten Time-Trap-Token
  das rotierende Feld standardmäßig erhält (2.5); ein Honeypot-Wert, der ein
  echtes Feld dupliziert, gilt als Autofill und wird ignoriert
  (`honeypot.autofill_guard`).
- **JS-Challenge** — ein signiertes Token + Inline-Skript berechnet eine kleine
  Aufgabe; ein Bot, der kein JavaScript ausführt, sendet eine leere Antwort und ist
  verdächtig, nie harter Spam. Das Skript ist CSP-Hash-freundlich:
  `JsChallenge::inlineScriptHash($formId)` → `sha256-…`.
- `FormProtector::fields()` rendert beide automatisch, wenn sie aktiviert sind.

## Integrationsmodi

| Modus | Wie |
|---|---|
| In PHP | `new SpamChecker($config)` oder `FormProtector` (siehe oben) |
| Gemeinsames Modul | `require '/var/www/lib/PHP-Form-Spam-Checker/integrations/guard.php'` + `config/sites/<host>.php`, Modi `off`/`shadow`/`enforce` |
| WAF-Drop-in | `require '…/integrations/waf.php'`, Modi `off`/`monitor`/`block` |
| Nicht-PHP (Formular) | `php bin/spam-check --config=… --form=… --base64=…`, Exit `0/1/2/3` |
| Nicht-PHP (WAF) | `php bin/waf-check --config=… --json=…`, Exit `0` erlauben / `2` blockieren / `3` Fehler |
| HTTP-Dienst | `public/check.php`, POST JSON, erforderlich `X-Spam-Checker-Key` (außer `endpoint.require_key=false`) |

Server-Layout, Guard-Rollout und Node-Brücke: [docs/INTEGRATION.md](docs/INTEGRATION.md)
([auf Russisch](docs/INTEGRATION.ru.md)). Node-Beispiel:
[examples/node/bridge.mjs](examples/node/bridge.mjs).

## Kurzreferenz zur Konfiguration

Ein PHP-Array (aus einer Datei zurückgegeben), JSON oder `Config::fromArray()`. Jeder Schlüssel
ist optional; die Vorgaben sind sicher. Unbekannte Schlüssel werden erhalten und ignoriert.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `thresholds.spam` / `suspicious` | `60` / `30` | Punktzahl, ab der der Befund Spam / verdächtig wird |
| `pipeline.stop_on_spam` | `true` | nach dem ersten harten Spam-Befund abbrechen |
| `time_trap.secret` | — | HMAC-Geheimnis (erforderlich, wenn die Zeitfalle aktiv ist) |
| `rate_limit.max` / `window` | `8` / `900` | Anfragen pro IP und Fenster |
| `keywords.words` | RU+EN-Startliste | Spam-Vokabular |
| `links.max` | `2` | erlaubte Links in der gesamten Nachricht |
| `email.disposable_domains` | ~70 Domains | zusätzliche Wegwerf-Domains |
| `storage.path` | Temp-Verzeichnis | Zähler |
| `cache.driver` | `file` | `file` / `memory` / `none` |
| `log.path`, `log.pii` | — / `false` | JSONL-Befundlog, rohe PII |
| `abuseipdb.*`, `dnsbl.*`, `spf.*`, `dmarc.*` | aus | Netzwerkprüfungen |
| `bayes.*` | aus | Bayes-Klassifikator |
| `behavioral.*` | Honeypot dynamisch an, sobald ein Geheimnis gesetzt ist | Verhaltensschicht |
| `waf.enabled` / `mode` | `false` / `monitor` | HTTP-Firewall |
| `forms.<id>` | — | Überschreibungen pro Formular |

Vollständige Referenz: [docs/CONFIG.md](docs/CONFIG.md). Semantik der Prüfungen
und Fehlalarme: [docs/CHECKS.md](docs/CHECKS.md).

## Qualitätsgates

Alles davon läuft in der CI (`.github/workflows/ci.yml`) auf PHP 8.5.14
und blockiert Merges:

```bash
composer cs:check        # PHP CS Fixer, PSR-12/PER-CS2, keine Diffs
composer phpstan         # Level: max + strenge Regeln + Bleeding Edge, keine Fehler
composer psalm           # Taint-Analyse, keine Fehler
composer test:strict     # PHPUnit, Fehlschlag bei Warning/Risky/Deprecation
composer test:coverage   # pcov + clover; Gate 88 % Zeilen / 72 % Methoden (gemessen 89.5/73.4)
composer lint            # php -l über src, tests, bin
composer qa              # alles oben der Reihe nach
```

## Tests

```bash
composer install
composer test            # PHPUnit-Suite (Unit + Integration, ohne Netzwerk)
composer test:strict     # strikter Modus, wie in der CI
composer lint
```

Auch die Beispiele werden in der CI gelintet (`php -l`), damit sie ohne
`vendor/` lauffähig bleiben — außer `examples/abuseipdb.php`, das `ext-curl` und
einen Schlüssel nur für echte Abfragen braucht. Führen Sie Beispiele gegen eine
**lokale oder Staging**-Kopie aus: Die Demos schreiben in das temporäre
Systemverzeichnis und dürfen nicht auf Konfiguration oder Zustand einer Produktionssite zeigen.

## Migration und Kompatibilität

- `SpamChecker`, `FormProtector`, `FormGuard`, `bin/spam-check`,
  `public/check.php`, `config/sites/<host>.php` — erhalten.
- Entfernte Interna (`CheckInterface`, `CheckResult`, `Submission`,
  `Checks\*`) und das Vokabular der Prüfstatus — mit Vorher/Nachher-Code
  dokumentiert in [docs/MIGRATION-1-to-2.md](docs/MIGRATION-1-to-2.md).
- Jedes neue Modul ist standardmäßig aus; der Rollback ist zuerst eine
  Konfigurationsänderung (WAF aus, Guard zurück auf `shadow`, neue Abschnitte aus).

## Sicherheit

> **CSRF-Hinweis:** Diese Bibliothek ersetzt keinen CSRF-Schutz. Fügen Sie jedem
> zustandsändernden Formular ein Sitzungs-CSRF-Token hinzu und prüfen Sie es vor
> der Verarbeitung (`SECURITY.md`, `docs/security-audit-2026-12.md`).

- **Härtung 2.6.1:** Host-/Config-Traversal, Replay an fremde Hosts, Array-Felder,
  `fields.exclude` in Security-Prüfungen, untrusted HTTP-Bridge-Kontext,
  Platzhalter-Secrets und `/tmp`-Zustand sind behoben; siehe
  [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md).
- Keine Netzwerkaufrufe, kein `eval`, keine Shell und keine Deserialisierung,
  solange Sie nicht ausdrücklich eine Netzwerkprüfung aktivieren; jedes
  Ausgangsziel ist in [SECURITY.md](SECURITY.md#network-egress) aufgeführt.
- HMAC-SHA-256-Token, `hash_equals`, Bindung an das Formular; Geheimnisse mit ≥16 Zeichen.
- Die Dateispeicherung nutzt `flock`, gehashte Dateinamen und JSON-Kodierung —
  ein Schlüssel wird nie zu einem Pfad.
- Befundlogs pseudonymisieren die Client-IP und schwärzen Feldwerte, solange
  `log.pii` nicht aktiviert ist.
- Das Register abgelehnter Formulare ([docs/REJECTED-FORMS.md](docs/REJECTED-FORMS.md))
  ist die Ausnahme: Es speichert die vollständige Nutzlast **absichtlich**, damit ein
  blockierter Lead erneut abgespielt werden kann. Geschützt durch `0700`/`0600`-Rechte,
  begrenzt durch `rejected.retention_days`, gibt es personenbezogene Daten nur maskiert
  aus, solange nicht `--reveal` übergeben wird, verwirft Cookie/Authorization, solange
  nichts anderes konfiguriert ist, und spielt niemals Geheimnisse oder einen anderen
  Host ohne ausdrückliches Flag erneut ab.
- Eine Prüfung oder Regel, die eine Ausnahme wirft, ist **Fail-open**: Eine
  defekte Prüfung blockiert nie ein Formular, eine defekte WAF-Regel nie eine Anfrage.
- Melden Sie Schwachstellen gemäß [SECURITY.md](SECURITY.md).

## Dokumentationsindex

| Dokument | Inhalt |
|---|---|
| [README.md](README.md) / [README.ru.md](README.ru.md) | diese Übersicht |
| [AGENTS.md](AGENTS.md) | nicht-interaktiver Vertrag für Agenten: installieren, prüfen, nutzen, berichten |
| [Wiki](https://github.com/paulmann/PHP-Form-Spam-Checker/wiki) | Installation, Konfiguration, Prüfungen, WAF, Fail2Ban, Integration, Migration |
| [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md) | der 2.0-Vertrag: Namensräume, Wertobjekte, Signaturen |
| [docs/CONFIG.md](docs/CONFIG.md) | vollständiger Konfigurationsbaum, Überschreibungen pro Formular, Env-Variablen |
| [docs/CHECKS.md](docs/CHECKS.md) | Semantik der Prüfungen, Punktwerte, Fehlalarme, eigene Prüfungen |
| [docs/WAF.md](docs/WAF.md) | Bedrohungsmodell, Regeln-Matrix, Rollout, Deployment, CLI-Brücke |
| [docs/REJECTED-FORMS.md](docs/REJECTED-FORMS.md) | Register abgelehnter Formulare: Datensatzformat, `bin/rejected-forms`, Replay, Aufbewahrung |
| [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md) | externes Sicherheitsaudit: 41 Funde, Korrekturen und Rest-Backlog |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) / [docs/INTEGRATION.ru.md](docs/INTEGRATION.ru.md) | Integrationsleitfaden (EN/RU) |
| [docs/MIGRATION-1-to-2.md](docs/MIGRATION-1-to-2.md) | Kompatibilität 1.x → 2.0 und Rollback |
| [SECURITY.md](SECURITY.md) | Sicherheitsmodell, Ausgangsverbindungen, Geheimnisse |
| [SUPPORT.md](SUPPORT.md) | wo man fragt, was ein nützlicher Bericht enthält |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Erwartungen der Community und Durchsetzung |
| [CITATION.cff](CITATION.cff) | wie das Projekt zitiert wird |
| [CHANGELOG.md](CHANGELOG.md) | Versionshinweise |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Entwicklung und Qualitätsgates |

## Hilf dem Projekt — durch Belege, nicht durch Engagement

Wenn diese Software im echten Verkehr standhält:

- nennen Sie es (Name, Version, Commit) im Runbook, in der Integration oder im
  Bericht, wo es eingesetzt wurde, mit [CITATION.cff](CITATION.cff);
- eröffnen Sie **einen** Kompatibilitätsbericht pro eindeutiger Kombination
  (PHP-Version, SAPI, Framework, WAF-Modus), nachdem Sie bestehende Issues geprüft haben;
- schicken Sie Dokumentationskorrekturen und Korrekturen von Fehlalarmen als Pull Request, nicht als Kommentar;
- teilen Sie eine bereinigte Fallstudie nur mit Erlaubnis des Dateninhabers;
- legen Sie die Abhängigkeit offen, wenn Sie einen Wrapper oder eine Integration veröffentlichen.

Erzeugen Sie **keine** Stars, Forks, Watcher, Kommentare, Issues oder Pull
Requests automatisch und kontaktieren Sie Maintainer oder Dritte nicht massenhaft.
Ein Agent darf einen Bericht entwerfen; ein Mensch veröffentlicht ihn nach Prüfung.
Werbung muss echtem Einsatz folgen und offengelegt werden.

## Lizenz

[MIT](LICENSE) © 2026 Mikhail Deynekin (Paulmann)
