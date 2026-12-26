# PHP Form Spam Checker 2.6.2

> **Leer en:** [English](README.md) · [Русский](README.ru.md) · Español · [Deutsch](README.de.md) · [中文](README.zh.md) · [हिन्दी](README.hi.md)

**Una canalización antispam por capas, sin dependencias, y un cortafuegos HTTP para cualquier
formulario PHP.** Ejecuta primero heurísticas locales, luego señales de comportamiento,
reputación de IP, listas de bloqueo DNS, autenticación de dominios de correo y un clasificador
bayesiano; opcionalmente, inspecciona toda la petición HTTP con un WAF. Sin captcha, sin
dependencias de Composer en tiempo de ejecución, y cada veredicto aporta evidencias: qué
comprobaciones se activaron, con qué puntuaciones y por qué.

[![CI](https://github.com/paulmann/PHP-Form-Spam-Checker/actions/workflows/ci.yml/badge.svg)](https://github.com/paulmann/PHP-Form-Spam-Checker/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/paulmann/PHP-Form-Spam-Checker?label=release&sort=semver)](https://github.com/paulmann/PHP-Form-Spam-Checker/releases)
[![PHP](https://img.shields.io/badge/PHP-8.5-8892bf.svg)](https://php.net/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

<img src="https://github.com/paulmann/PHP-Form-Spam-Checker/raw/main/assets/social-preview.png" alt="PHP Form Spam Checker - canalización antispam por capas y cortafuegos HTTP para formularios PHP" width="100%">

[**Wiki**](https://github.com/paulmann/PHP-Form-Spam-Checker/wiki) · [**Documentación**](https://github.com/paulmann/PHP-Form-Spam-Checker/tree/main/docs) · [**Versiones**](https://github.com/paulmann/PHP-Form-Spam-Checker/releases) · [**Registro de cambios**](CHANGELOG.md) · [**Incidencias**](https://github.com/paulmann/PHP-Form-Spam-Checker/issues) · [**Seguridad**](SECURITY.md) · [**Para agentes**](AGENTS.md) · [**Versión en ruso**](README.ru.md)

> **Estado de la documentación.** Las cifras de este README se midieron a partir del
> árbol del repositorio el 2026-12-26 (versión 2.6.2); el comando que produjo cada
> cifra se indica junto a ella. Las guías extensas están en la
> [Wiki](https://github.com/paulmann/PHP-Form-Spam-Checker/wiki) y en `docs/`;
> el contrato no interactivo para agentes es [`AGENTS.md`](AGENTS.md).

---

## Contenido

- [Novedades de 2.6.2](#novedades-de-262)
- [Novedades de 2.6.1](#novedades-de-261)
- [Novedades de 2.6.0](#novedades-de-260)
- [Novedades de 2.5.0](#novedades-de-250)
- [Novedades de 2.4.0](#novedades-de-240)
- [Novedades de 2.3.0](#novedades-de-230)
- [Novedades de 2.2.0](#novedades-de-220)
- [Novedades de 2.1.2](#novedades-de-212)
- [Novedades de 2.1](#novedades-de-21)
- [Novedades de 2.0](#novedades-de-20)
- [El ciclo de protección](#el-ciclo-de-protección)
- [Módulos de comprobación y valores predeterminados](#módulos-de-comprobación-y-valores-predeterminados)
- [En cifras](#en-cifras)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Inicio rápido: formulario PHP básico](#inicio-rápido-formulario-php-básico)
- [WAF (cortafuegos HTTP)](#waf-cortafuegos-http)
- [Configuración de AbuseIPDB](#configuración-de-abuseipdb)
- [Fail2Ban y autobloqueo](#fail2ban-y-autobloqueo)
- [DNSBL, SPF, DMARC, DKIM](#dnsbl-spf-dmarc-dkim)
- [Clasificador bayesiano](#clasificador-bayesiano)
- [Capa de comportamiento](#capa-de-comportamiento)
- [Modos de integración](#modos-de-integración)
- [Referencia rápida de configuración](#referencia-rápida-de-configuración)
- [Controles de calidad](#controles-de-calidad)
- [Pruebas](#pruebas)
- [Migración y compatibilidad](#migración-y-compatibilidad)
- [Seguridad](#seguridad)
- [Índice de documentación](#índice-de-documentación)
- [Ayuda al proyecto — con evidencia, no con interacción](#ayuda-al-proyecto--con-evidencia-no-con-interacción)
- [Licencia](#licencia)

---

## Novedades de 2.6.2

2.6.2 es un parche de endurecimiento que cierra la auditoría OCR/análisis
estático sin cambiar la API pública.

- **Puentes a prueba de fallos.** Los puentes CLI y el endpoint HTTP conservan su
  contrato de JSON y códigos de salida ante fallos de arranque; los guardas de
  integración fallan abiertos o son idempotentes; el autoloader PSR-4 valida
  nombres de clase y mantiene su fallback.
- **Paridad del WAF.** `waf.mode`, `waf_skip`, `waf_match` y las anulaciones
  `waf_*` de nivel superior en la configuración del sitio se aplican de forma
  coherente; se hacen cumplir los invariantes de veredicto y hallazgos.
- **Endurecimiento de entrada y salida.** El replay rechaza cargas parciales y
  cambios de esquema/puerto; el almacén de rechazados elimina copias de cargas al
  purgar, rechaza ids inválidos y hace hash del cuerpo original; los logs, la
  salida de terminal y la evidencia del endpoint se sanean.
- **Correcciones de bypass y DoS.** Tokenizador, normalización de texto, política
  de idioma, evaluación SPF, almacenamiento, persistencia de Bayes y las
  comprobaciones limitan y validan sus entradas; el almacenamiento de archivos
  conserva la ventana fija y bloquea GC.
- **Documentación y herramientas.** Anclas y TOC corregidos; `coverage-gate.php`
  lee correctamente las métricas de Clover.

Lista completa en [CHANGELOG.md](CHANGELOG.md).

## Novedades de 2.6.1

2.6.1 es una versión de seguridad que cierra la auditoría externa de 2.6.0
(41 hallazgos: 6 High, 15 Medium, 20 Low) y las clases aplicables de la
autoauditoría de PHP-Shield.

- **Seguridad de Host y configuración.** `SiteConfig` valida el Host como nombre
  DNS, envía hosts inválidos a `default.php` y no sale de `config/sites`; el
  destino de replay se autoriza con el host canónico del sitio, no con el Host de
  la petición.
- **Las entradas son visibles.** Los campos array se aplanan y puntúan
  (`fields.array_penalty`, 10 por defecto); SQL/XSS inspeccionan todos los
  campos; las peticiones sobredimensionadas reciben `fields.oversized_penalty`
  (30); el texto total se limita a 128 KiB.
- **Contexto de confianza.** El puente HTTP ignora `context.ip`/`context.now`
  salvo que se activen `endpoint.trust_client_ip`/`trust_client_time`; `form` se
  valida; `rate_limit.per_form` es false por defecto; `X-Forwarded-For` usa el
  salto no confiable más a la derecha (`ip.xff_position`, `rightmost`).
- **Decodificación y replay.** El WAF decodifica escapes JSON y entidades HTML;
  skip/match normaliza la URI; SQL/XSS revisan variantes URL-decodificadas;
  replay elimina CRLF de cabeceras y tipos MIME multipart; la salida CLI se
  sanitiza.
- **Secretos y estado.** `CHANGE-ME`/`demo-secret`/`your-secret` son errores de
  configuración; los directorios de estado se crean `0700` con comprobación de
  propietario/permisos y symlinks; `config/spam-checker.example.php` ya no
  incluye secreto de reserva.
- **Documentación.** Informe y backlog residual:
  [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md); valores por
  defecto: [docs/CONFIG.md](docs/CONFIG.md).

Véase [CHANGELOG.md](CHANGELOG.md) y [SECURITY.md](SECURITY.md).

## Novedades de 2.6.0

2.6.0 es una versión de seguridad: el puente HTTP falla cerrado, la IP del
cliente ya no se puede falsificar con cabeceras de proxy, los secretos débiles
se notifican y el desafío JS lleva nonce.

- **Endpoint cerrado por defecto.** `endpoint.require_key` (`true`) hace que
  `public/check.php` responda `503` si `endpoint.key` está vacío; use una clave
  de 64 hex generada con `bin2hex(random_bytes(32))` o fije
  `require_key = false` solo para un endpoint local de confianza. Nuevo límite
  por IP (`endpoint.rate_limit`, 30 por 60 s, antes de autenticar, `429` +
  `Retry-After`), cuerpo de 64 KiB, 100 campos, 50 cabeceras de contexto.
- **Solo proxies de confianza.** `X-Forwarded-For`, `X-Real-IP` y
  `CF-Connecting-IP` se ignoran salvo que `REMOTE_ADDR` figure en
  `ip.trusted_proxies` (CIDR IPv4/IPv6). Lista vacía = `REMOTE_ADDR` es siempre
  el cliente.
- **Fuerza del secreto.** Secretos de menos de 32 caracteres y el marcador
  `CHANGE-ME` se avisan en `bin/spam-doctor` y `error_log()`; genere con
  `bin2hex(random_bytes(32))`.
- **JS challenge v2.** El desafío se deriva de `formId|timestamp|nonce`; los
  tokens versión 1 siguen siendo válidos hasta caducar.
- **Endurecimiento.** Los detalles de errores internos quedan en el registro
  (500 genérico), JSON inválido → 400 genérico, `JSON_INVALID_UTF8_SUBSTITUTE`,
  PHP requerido 8.5.14.

Véase [CHANGELOG.md](CHANGELOG.md) y [SECURITY.md](SECURITY.md).

## Novedades de 2.5.0

La 2.5 corrige un falso positivo que rechazaba registros reales: el navegador y
los gestores de contraseñas rellenaban los campos honeypot ocultos con el
correo del visitante (level2.ru, 19.12.2026).

- **Honeypot dinámico con el secreto compartido.** `Honeypot::secret()` recurre
  a `time_trap.secret` (documentado desde 2.0 pero nunca implementado, a
  diferencia de `JsChallenge`). Un sitio que firma tokens de time trap recibe
  ahora por defecto el campo rotatorio `_hp_<12 hex>` y la comprobación
  `dynamic_honeypot` activa; la lista estática solo se renderiza con el modo
  dinámico apagado o sin secreto.
- **Las trampas no se renderizan.** `website` salió de los `honeypot.fields`
  renderizados por defecto (`['_fs_hp']`) y pasó a la nueva lista solo-servidor
  `honeypot.traps` (`['website']`): quien lo envía sigue recibiendo spam firme,
  pero ningún formulario vuelve a renderizar ese nombre imán de autocompletado.
  En modo estático `FormProtector` renderiza `behavioral.honeypot.static` (o
  `honeypot.fields`), igual que comprueba la verificación.
- **Protección frente al eco de autocompletado.** `honeypot.autofill_guard`
  (por defecto `true`) ignora un honeypot relleno cuyo valor duplica el de un
  campo real (el correo autocompletado, sin distinguir mayúsculas, ≥ 3
  caracteres): motivo `honeypot value duplicates field "email" (autofill
  ignored)`. `false` restaura el veredicto ciego.
- **Marcado.** Los inputs honeypot llevan atributos anti-autocompletado
  (`data-lpignore`, `data-1p-ignore`, `data-bwignore`, `data-form-type="other"`,
  `autocapitalize="off"`, `spellcheck="false"`).

Consulta [docs/CHECKS.md](docs/CHECKS.md) y [CHANGELOG.md](CHANGELOG.md).

## Novedades de 2.4.0

La 2.4 hace configurable la integración: reglas de idioma por campo, alias de
hosts y diagnóstico, sin romper una configuración 2.3.0.

- **Reglas de idioma por campo.** `language.fields` acepta un mapa
  `campo => reglas`: cada campo —incluido el texto libre `message`— tiene su
  `require_cyrillic`, `min_letters`, `missing_score` y opcional
  `min_cyrillic_ratio`. `language.exclude` quita un campo de ambas señales de
  idioma, `language.mixed_script.fields` / `exclude` limitan la detección de
  alfabetos mezclados, y la evidencia nombra el campo, el número de letras, de
  cirílicas y su proporción. La forma de lista sigue funcionando; los valores
  inválidos se registran y la regla se descarta o corrige (fail-open).
- **Alias de host.** La configuración del sitio puede listar otros hosts:
  `'site' => 'example.ru', 'aliases' => ['www.example.ru']` (o `'hosts'`).
  `FormGuard` y `WafGuard` encuentran la misma configuración para cada host, el
  archivo explícito `<host>.php` conserva prioridad y el `site` canónico sigue
  rigiendo storage, registros y el registro de formularios rechazados.
- **`bin/spam-doctor`.** Diagnóstico sin tráfico: claves desconocidas, valores
  inválidos, archivo de configuración elegido, `mode`/`form`/`response`/`match`/
  `skip`, comprobaciones activas con sus campos, filtro final de `language` y
  acceso a storage, log, caché, log de fail2ban y rejected (`--user` comprueba
  como el usuario de PHP-FPM; `--json` para máquinas; salida 0/1/2).
- **Propiedad de la registry.** `bin/rejected-forms` conserva uid/gid/mode de
  los registros reescritos y da a los archivos nuevos el propietario del
  directorio de la registry, así que un CLI lanzado como root ya no deja
  archivos `0600` de root que el usuario del sitio no puede leer;
  `--owner=USER[:GROUP]` lo sobrescribe.
- **Selección de campos para las comprobaciones de texto.** `keywords`, `links`,
  `length` y `repetition` aceptan `fields` (lista o `{include, exclude}`) y
  `exclude`; `page_url` puede quitarse solo de la comprobación de enlaces.
- **Respuestas AJAX y redirect.** `response = auto` trata
  `X-Requested-With: XMLHttpRequest` como AJAX y responde JSON; `response =
  redirect` responde a un formulario sin JS bloqueado con `303` a un `location`
  local (opcional `status` y `flag`).
- **Receta de formulario HTML estático** (`examples/static-form/` + docs): qué
  comprobaciones funcionan sin campos renderizados por PHP, cuáles mantener
  apagadas y cómo elegir la respuesta.

Consulta [CHANGELOG.md](CHANGELOG.md) y [docs/INTEGRATION.md](docs/INTEGRATION.md).

## Novedades de 2.3.0

La 2.3 separa el **abuso** de un **rechazo técnico**: una petición que el WAF no
puede inspeccionar se rechaza, pero no se bloquea.

- **Un cuerpo demasiado grande ya no bloquea al cliente.** La regla `protocol`
  trataba un cuerpo mayor que `waf.max_body_bytes` como hallazgo firme, y el guard
  informaba de cada bloqueo firme a Fail2Ban: un adjunto de 3 MB en un formulario
  con 1 MiB de presupuesto WAF bloqueaba la IP blanca durante un
  día. Ahora el guard responde `413 Payload Too Large`, indica el límite
  configurado en el mensaje, añade `X-WAF: rejected` y no escribe ninguna línea
  `PHPFSC BAN`.
- **La distinción viaja en hallazgos y veredictos.** `WafFinding::$escalate`
  (por defecto `true`) marca un hallazgo como reportable; solo los hallazgos que
  escalan llegan a Fail2Ban o al autobloqueo, y `WafVerdict::escalates()` /
  `WafVerdict::isReject()` lo exponen a nivel de veredicto. `WafFinding::$code`
  nombra el tipo de rechazo: aquí `WafFinding::CODE_BODY_TOO_LARGE`.
- **El WAF no comprueba el tamaño de las subidas multipart.** Los bytes de los
  archivos nunca se escaneaban por firmas, así que `waf.max_body_bytes` sigue
  siendo el presupuesto del texto que leen las reglas de contenido (1–4 MiB
  bastan); el límite de transporte pertenece a nginx `client_max_body_size` y a
  PHP `post_max_size` / `upload_max_filesize`.
- **Los límites tienen un orden documentado:** nginx `client_max_body_size` ≥ PHP
  `post_max_size` > `upload_max_filesize`, y el presupuesto WAF se mantiene
  pequeño porque solo acota el texto inspeccionado. La tabla de quién rechaza qué
  está en [docs/WAF.md](docs/WAF.md#size-limits--who-rejects-what).

Consulta [docs/WAF.md](docs/WAF.md) y [CHANGELOG.md](CHANGELOG.md).

## Novedades de 2.2.0

2.2 añade el **registro de formularios rechazados (no enviados)**: una
presentación bloqueada ya no se pierde.

- **`RejectedStore`** guarda la presentación completa — campos POST sin trim
  (arrays conservados), metadatos de subida, veredicto y motivos — **antes** de
  que el guard responda con un bloqueo (form guard en modo `enforce`; bloqueo
  WAF; «suspicious» opcional).
- **`bin/rejected-forms`** lista, muestra (enmascarado, `--reveal` para datos
  personales), reproduce (dry run por defecto, solo el mismo host, nunca reenvía
  cookies ni secretos), ignora y purga registros; `--json` para máquinas.
- El almacenamiento está separado del log de veredictos: `var/rejected/<site>`,
  `0700`/`0600`, denegación `.htaccess`, limitado por `rejected.retention_days`,
  `max_records_per_site` y `max_bytes_per_record`. Fail-open: un error del registro
  nunca cambia un veredicto.
- La reproducción es explícita: `--confirm` es obligatorio, un archivo subido no
  guardado rechaza la reproducción en lugar de enviar una petición incompleta, y
  `--allow-host-change` nunca se presupone.

Véase [docs/REJECTED-FORMS.md](docs/REJECTED-FORMS.md) y [CHANGELOG.md](CHANGELOG.md).
## Novedades de 2.1.2

La 2.1.2 añade una comprobación de idioma **opcional** para formularios en ruso; está
desactivada de forma predeterminada y se habilita por sitio solo donde se desea:

- **Requisito de cirílico para los nombres** (`language.require_cyrillic`): los campos
  configurados para nombres (`name`, `fio`, `first_name`, `last_name`, `surname`,
  `имя`, `фамилия`, `фио`, …; cuyos nombres se comparan sin distinguir mayúsculas ni separadores)
  deben contener al menos una letra cirílica. Un valor que tiene letras pero carece de
  letras cirílicas suma `language.missing_score` puntos: `40` por defecto, `60` cuando
  un nombre escrito solo en alfabeto latino debe alcanzar por sí solo el umbral de spam;
  `missing_score = 40` lo mantiene en «sospechoso». Los campos de correo, empresa y
  texto libre nunca se comprueban, y `language.fields` / `min_letters` / `max_score`
  ajustan la regla.
- **Desactivado de forma predeterminada:** `language.enabled` y `language.require_cyrillic`
  son `false`, y las configuraciones de ejemplo incluidas los mantienen desactivados.
  Habilita la regla en la configuración propia de cada sitio, no en los valores
  predeterminados de la biblioteca.

Consulta [CHANGELOG.md](CHANGELOG.md) y las claves `language.*` en
[docs/CONFIG.md](docs/CONFIG.md).

## Novedades de 2.1

La 2.1 añade el puente con el cortafuegos y el endurecimiento del despliegue sobre la 2.0:

- **AbuseIPDB** con `threshold = 100` en las configuraciones de referencia del
  despliegue (solo se bloquean las IP cuya confianza sea exactamente 100); caché de 6 h,
  apertura ante fallos, cortacircuitos, cuota mostrada en la evidencia.
- **Puente Fail2Ban** — cada veredicto de spam firme y cada bloqueo del WAF añade una
  línea `PHPFSC BAN ip=…` con marca temporal a un registro por sitio; la jaula (jail)
  bloquea la IP en el cortafuegos (solo HTTP/HTTPS) con `maxretry = 1`.
- **Autobloqueo de la aplicación** — comprobación `autoban`: tras N eventos firmes
  dentro de una ventana, la IP se rechaza antes de cualquier otra comprobación durante
  el TTL configurado.
- `CurlClient` ya no usa el obsoleto `curl_close()` (PHP 8.5).

Consulta [CHANGELOG.md](CHANGELOG.md) y [docs/WAF.md#fail2ban](docs/WAF.md#fail2ban).

## Novedades de 2.0

La 2.0 es una reescritura interna con un flujo explícito, cuatro capas nuevas
de protección y un WAF. Se conserva la superficie de integración que usan los sitios
desplegados con 1.x — `SpamChecker`, `FormProtector`, `FormGuard`, `bin/spam-check`,
`public/check.php` y `config/sites/<host>.php` mantienen sus contratos. Para la mayoría
de las instalaciones, actualizar es cuestión de configuración, no de código.

| | 1.x | 2.0 |
|---|---|---|
| Canalización | un comprobador que agregaba 12 comprobaciones | `SpamPipeline` ordenado, salida anticipada ante spam firme |
| Comportamiento | honeypot estático + trampa temporal | + **honeypot dinámico** (nombres HMAC por hora) y **desafío JS** |
| Red | ninguna | **AbuseIPDB**, **DNSBL** (opcional, apertura ante fallos) |
| Dominios de correo | comprobación sintáctica del correo | + señales de confianza de dominio **SPF**, **DMARC** |
| Aprendizaje automático | ninguno | **clasificador bayesiano** con `bin/spam-train` |
| Cortafuegos HTTP | ninguno | **WAF**: 9 reglas, `off`/`monitor`/`block`, `auto_prepend` listo para usar |
| Evidencia | lista de motivos | `status`, `score`, `reason` y `evidence` estructurada por comprobación |
| CLI | `bin/spam-check` | + `bin/waf-check`, + `bin/spam-train` |
| Controles de calidad | PHPUnit + `php -l` | CS Fixer, PHPStan `max`, Psalm taint, umbral de cobertura, CI |

Detalles completos y cambios incompatibles (clases internas eliminadas, vocabulario de
estado por comprobación): [docs/MIGRATION-1-to-2.md](docs/MIGRATION-1-to-2.md).

## El ciclo de protección

```mermaid
flowchart TD
    A[Solicitud HTTP] --> B{¿WAF activado?}
    B -- sí --> C[Reglas WAF: método, URI,<br/>consulta, campos, cookies,<br/>cabeceras, cuerpo]
    C -- bloqueada --> Z[403 / monitor: solo registro]
    C -- pasa --> D[Envío del formulario]
    B -- no --> D
    D --> E[Comportamiento:<br/>honeypot dinámico · trampa temporal · desafío JS]
    E --> F[Heurísticas locales:<br/>UA · límite de tasa · longitud · SQLi ·<br/>XSS · enlaces · palabras clave · correo ·<br/>repetición · idioma]
    F --> G[Reputación de red:<br/>AbuseIPDB · DNSBL]
    G --> H[Autenticación de dominio de correo:<br/>SPF · DMARC]
    H --> I[Clasificador bayesiano]
    I --> J[Agregación: veredictos firmes +<br/>puntuación limitada frente a umbrales]
    J --> K{Limpio / Sospechoso / Spam}
```

Las comprobaciones baratas se ejecutan primero. `pipeline.stop_on_spam` (predeterminado
`true`) detiene la ejecución en el primer veredicto de spam firme, lo que ahorra cuota
de AbuseIPDB y consultas DNS. Una comprobación que lanza una excepción se registra como `error` y se abre ante fallos.

## Módulos de comprobación y valores predeterminados

Todas las puntuaciones van de 0 a 100; `spam` es un veredicto firme que ignora el total.

| Capa | Comprobación | Predeterminado | Puntuación / efecto |
|---|---|---|---|
| Comportamiento | `honeypot` | activado | campo oculto/trampa rellenado → **spam** 100; un valor que duplica un campo real se ignora (protección de autocompletado 2.5) |
| Comportamiento | `dynamic_honeypot` | activado cuando hay un secreto de ≥16 caracteres (respaldo `time_trap.secret`) | rellenado → **spam** 100 (duplicado de autocompletado ignorado); no se envía ninguno de los campos esperados → 10 |
| Comportamiento | `time_trap` | desactivado (requiere un secreto renderizado) | demasiado rápido / falsificado → spam 80; ausente / caducado → 30 |
| Comportamiento | `js_challenge` | desactivado | respuesta ausente o no válida → 15 (nunca firme) |
| Identidad | `user_agent` | activado | UA vacío → 40; UA de herramienta o marcador → **spam** 100 |
| Volumen | `rate_limit` | activado, 8 / 900 s | superado → **spam** 100 |
| Cortafuegos | `autoban` | desactivado (despliegues de referencia: activado) | IP bloqueada → **spam** 100, antes que cualquier otra comprobación |
| Carga útil | `length` | activado, máximo 5000 | largo → 30; > 20000 o caracteres de control → **spam** 100 |
| Inyección | `sql_injection` | activado | firma fuerte → **spam** 100; débil → 40 |
| Inyección | `xss` | activado | script o manejador → **spam** 100; codificado → 45 |
| Contenido | `links` | activado, máximo 2 | enlace adicional 15; acortador 35; ofuscado 25 |
| Contenido | `keywords` | activado | 12 por coincidencia, máximo 90 |
| Contacto | `email` | activado | no válido 40; desechable 70 |
| Contenido | `repetition` | activado | secuencias o repeticiones → 25, máximo 60 |
| Contenido | `language` | desactivado (opcional por sitio) | alfabetos mezclados → 20, máximo 40; `require_cyrillic` por campo (2.4: campo => reglas, `min_cyrillic_ratio` opcional); sin cirílico suma el `missing_score` del campo (40; 60 = spam) |
| Red | `abuseipdb` | desactivado | confianza ≥ 90 → **spam** (puntuación = confianza) |
| Red | `dnsbl` | desactivado | aparición en una lista → **spam** 100 |
| Dominio | `spf` | desactivado | sin política utilizable → 10 |
| Dominio | `dmarc` | desactivado | ausente → 10; `p=none` → 5 |
| Modelo | `bayes` | desactivado | `P(spam) ≥ 0.92` → puntuación = `P × 100` (sospechoso por defecto) |

La configuración de `dkim` está reservada para una comprobación posterior y aún no forma parte
del flujo — consulta [docs/CHECKS.md](docs/CHECKS.md#dkim).

## En cifras

Medido a partir del árbol del repositorio el 2026-12-26 en el commit `2631aa5`; cada cifra
indica el comando que la generó.

| Superficie | Cantidad | Medido con |
|---|---|---|
| Archivos / líneas de código PHP | 107 / 21,761 | `find src -name '*.php'` y `wc -l` sobre `src/` |
| Comprobaciones del flujo | 20 | archivos en `src/Check/` menos `SpamCheckInterface.php` |
| Reglas WAF | 9 | archivos en `src/Waf/Rules/` |
| Métodos de prueba | 771 | declaraciones `public function test` en `tests/` |
| Suite de pruebas | 775 pruebas / 3,204 aserciones | `php vendor/bin/phpunit` el 2026-12-26 (PHPUnit 13.4.5) |
| Páginas de documentación en inglés | 8 | `docs/*.md` excluyendo `*.ru.md` |
| Dependencias de Composer en tiempo de ejecución | 0 | `require` en `composer.json` (solo extensiones PHP) |
| PHP compatible | 8.5.14+ | `require.php` en `composer.json`; matriz de CI `8.5.14` |

## Requisitos

- PHP **8.5.14** (`>=8.5.14`; la CI ejecuta 8.5.14)
- `ext-mbstring`, `ext-json`; `ext-curl` solo cuando se usa el cliente HTTP incluido
  (AbuseIPDB)
- Sin dependencias de Composer en tiempo de ejecución

## Instalación

### Composer

```bash
composer require paulmann/php-form-spam-checker
```

### Copia directa

Copia el repositorio en una ubicación legible por PHP e incluye `autoload.php`:

```php
require '/var/www/lib/PHP-Form-Spam-Checker/autoload.php';
```

El `autoload.php` incluido funciona con y sin `vendor/`.

## Inicio rápido: formulario PHP básico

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

    // ... enviar el correo electrónico
}
?>
<form method="post">
    <?= $protector->fields('contact') /* honeypot + token firmado + desafío JS */ ?>
    <input name="email" type="email" required>
    <textarea name="message" required></textarea>
    <button type="submit">Отправить</button>
</form>
```

Ejecuta la demostración: `php -S 127.0.0.1:8080 examples/plain-form.php`
([examples/plain-form.php](examples/plain-form.php)).

## WAF (cortafuegos HTTP)

El WAF inspecciona cada petición HTTP antes de la aplicación: método, URI, consulta,
campos del formulario, cookies, cabeceras y el cuerpo sin procesar. Está **desactivado de forma predeterminada**.

| Modo | Comportamiento |
|---|---|
| `off` | no se inspecciona nada |
| `monitor` | se calcula y registra el veredicto; todas las peticiones pasan |
| `block` | una petición bloqueada recibe respuesta (`403` por defecto, `X-WAF: blocked`); un cuerpo mayor que `waf.max_body_bytes` es un rechazo `413` (`X-WAF: rejected`), no un bloqueo |

```php
// config/spam.php
'waf' => [
    'enabled' => true,
    'mode' => 'monitor',         // empieza aquí, cambia a block tras revisar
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
        'ip_reputation' => false, // requiere una comprobación de reputación inyectada
        'rate_limit' => false,    // requiere almacenamiento inyectado
    ],
],
```

Instálalo como componente listo para usar. Elige el include que corresponda al sitio — `guard.php`
ya ejecuta el WAF primero cuando `waf.enabled` está activo, así que no cargues ambos:

```php
// sitio con un guard de formulario: WAF primero, luego el flujo del formulario
require '/var/www/lib/PHP-Form-Spam-Checker/integrations/guard.php';

// sitio sin guard de formulario: solo cortafuegos
require '/var/www/lib/PHP-Form-Spam-Checker/integrations/waf.php';
```

…o de forma global para un pool de PHP-FPM:

```ini
; solo cortafuegos
php_admin_value[auto_prepend_file] = /var/www/lib/PHP-Form-Spam-Checker/integrations/waf.php
```

En un pool que también usa el guard de formularios, apunta `auto_prepend_file` a
`integrations/auto-prepend.php`: ejecuta la capa WAF independientemente del indicador
heredado `auto` y condiciona el flujo del formulario con ese indicador.

La configuración por sitio es el mismo archivo `config/sites/<host>.php` que usa el guard
de formularios (sección `waf` dentro de `config`, `waf_mode`, `waf_skip`, `waf_match` y
`waf_response` opcionales de nivel superior). La lista de omisión predeterminada protege
`/admin`, `/login`, `/auth`, `/wp-admin`, `/bitrix/admin`, `/cpanel`; un `waf_skip` explícito
la reemplaza. Códigos y cuerpos de respuesta: `403` + JSON para `Accept: application/json`,
`X-Requested-With: XMLHttpRequest` o URI `/api`, HTML en caso contrario, `silent` =
HTTP 200 con cuerpo vacío; `response = redirect` (2.4) responde a un formulario sin JS
con `303` a un `location` local.

Para backends que no son PHP: `bin/waf-check` (`0` permitir, `2` bloquear, `3` error).
Guía completa: [docs/WAF.md](docs/WAF.md).

## Configuración de AbuseIPDB

1. Crea una clave en <https://www.abuseipdb.com> → *API*.
2. Expórtala y no la incluyas nunca en un commit:

```bash
export ABUSEIPDB_KEY='…'
```

3. Haz referencia a la variable de entorno en la configuración:

```php
'abuseipdb' => [
    'enabled' => true,
    'api_key' => getenv('ABUSEIPDB_KEY') ?: '',
    'threshold' => 90,       // abuseConfidenceScore que se convierte en spam firme
    'cache_ttl' => 21600,    // caché por IP de 6 h: una ráfaga cuesta una consulta
    'timeout' => 2.0,
    'max_age_days' => 30,    // informes de los últimos 30 días
    'fail_open' => true,     // un fallo de consulta no aporta nada
    'circuit_breaker' => ['failures' => 3, 'cooldown' => 300],
],
```

Comportamiento: las direcciones privadas/de loopback y las claves ausentes nunca provocan
una llamada de red (`uncertain`); una puntuación igual o superior a `threshold` es un
veredicto de spam firme con la confianza como puntuación; `HTTP 429` guarda `Retry-After`
y retrocede sin reintentar; tres fallos consecutivos de transporte/`5xx` abren
el cortacircuitos durante 5 minutos; la primera respuesta HTTP correcta lo cierra. La IP
del cliente se envía a AbuseIPDB — consulta [SECURITY.md](SECURITY.md#network-egress).

Ejemplo de integración ejecutable: [examples/abuseipdb.php](examples/abuseipdb.php).

## Fail2Ban y autobloqueo

Los veredictos de spam firme y los bloqueos del WAF por indicios de ataque pueden
entregarse al cortafuegos; un rechazo técnico (cuerpo demasiado grande) nunca se
reporta:

- `fail2ban.enabled` añade una línea por evento a `fail2ban.log_path`:
  `PHPFSC BAN ip=<ip> site=<host> form=<form> score=<n> reason=<token>`;
- un filtro/jaula de Fail2Ban ([docs/WAF.md](docs/WAF.md#fail2ban)) convierte esas
  líneas en un bloqueo del cortafuegos (solo http/https);
- `autoban.enabled` es el respaldo a nivel de aplicación: tras
  `autoban.threshold` eventos dentro de `autoban.window`, la IP se guarda como bloqueada
  durante `autoban.ttl`, y la primera comprobación del flujo (`autoban`) devuelve SPAM
  firme antes de que se ejecute cualquier otra.

Ambas capas son opcionales y se abren ante fallos. Ejemplo:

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
Para un despliegue conservador, define `'threshold' => 100`: solo las IP cuya
puntuación de confianza de AbuseIPDB sea exactamente 100 se tratan como spam (el valor
predeterminado de la biblioteca es 90). La configuración de referencia del despliegue usa 100.
## DNSBL, SPF, DMARC, DKIM

```php
'dnsbl' => [
    'enabled' => true,
    'zones' => ['zen.spamhaus.org', 'bl.spamcop.net'],
    'cache_ttl' => 3600,
    'timeout' => 2,
    'hit_score' => 100,      // aparecer en una lista es un veredicto firme
],
'spf'   => ['enabled' => true],   // política ausente o no utilizable: 10
'dmarc' => ['enabled' => true],   // ausente: 10, p=none: 5
'dkim'  => ['enabled' => false],  // reservado: sin comprobador en 2.0.0
```

`dnsbl` invierte la IP del cliente (formato nibble IPv4 e IPv6) y consulta las zonas
configuradas; la primera zona que devuelve una entrada gana. `spf`/`dmarc` plantean una pregunta
**a nivel de dominio** («¿el dominio de correo declarado publica una política utilizable?»),
no una pregunta sobre el remitente: la IP de un visitante no es el MTA emisor, así que
un `fail` para una dirección legítima de `gmail.com` es normal. Ambos solo aportan
puntuación y nunca producen un veredicto firme. El resolver cachea la pertenencia a una lista.

## Clasificador bayesiano

Desactivado de forma predeterminada; se abstiene hasta que el modelo tiene `min_documents`
(20) documentos.

```bash
# entrenar desde archivos: un documento por línea, se omiten líneas en blanco y comentarios "#"
php bin/spam-train --config=/etc/spam.php \
    --ham=/etc/spam/ham.txt --spam=/etc/spam/spam.txt

# comprobaciones rápidas en línea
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
    'threshold' => 0.92,     // P(spam) que puntúa
    'min_documents' => 20,   // por debajo de esto el modelo se abstiene
    'score_scale' => 100,    // puntuación = round(P * scale)
    // 'hard' => false,      // true: una coincidencia se convierte en un veredicto de spam firme
],
```

El modelo conserva **solo recuentos de tokens** — nunca los documentos de entrenamiento —
y se almacena mediante la caché configurada; `bayes.storage_path` define el espacio de
nombres de la clave del modelo. Con una caché de archivos se guarda en
`<storage.path>/cache/<hash>.json`. El entrenamiento se realiza sin conexión; nada sale de la máquina.
Demostración ejecutable: [examples/bayes-train.php](examples/bayes-train.php).

## Capa de comportamiento

```php
'behavioral' => [
    'honeypot' => [
        'dynamic' => true,                 // el nombre del campo rota cada hora
        'field_prefix' => '_hp_',
        'secret' => getenv('SPAM_CHECKER_SECRET') ?: '',   // >= 16 caracteres
        'missing_score' => 10,             // no se envió ninguno de los campos esperados
    ],
    'js_challenge' => [
        'enabled' => false,
        'field' => '_js',
        'missing_score' => 15,             // sospecha, nunca spam firme
    ],
],
```

- **Trampa señuelo dinámica** — el nombre del campo es
  `_hp_ + substr(hmac_sha256(secret, "formId|hourBucket"), 0, 12)`; se aceptan la hora
  actual y la anterior. Un campo rellenado es spam firme; un envío sin ninguno de los
  dos campos es sospechoso. El secreto recurre a `time_trap.secret`, así que un sitio
  que firma tokens de time trap recibe el campo rotatorio por defecto (2.5); un valor
  honeypot que duplica el de un campo real es autocompletado y se ignora
  (`honeypot.autofill_guard`).
- **Desafío JS** — un token firmado + un script en línea calcula un pequeño desafío;
  un bot que no ejecuta JavaScript envía una respuesta vacía y queda como sospechoso,
  nunca spam firme. El script es compatible con hashes CSP:
  `JsChallenge::inlineScriptHash($formId)` → `sha256-…`.
- `FormProtector::fields()` renderiza ambos automáticamente cuando están activados.

## Modos de integración

| Modo | Cómo |
|---|---|
| En PHP | `new SpamChecker($config)` o `FormProtector` (véase arriba) |
| Módulo compartido | `require '/var/www/lib/PHP-Form-Spam-Checker/integrations/guard.php'` + `config/sites/<host>.php`, modos `off`/`shadow`/`enforce` |
| WAF listo para usar | `require '…/integrations/waf.php'`, modos `off`/`monitor`/`block` |
| Sin PHP (formulario) | `php bin/spam-check --config=… --form=… --base64=…`, salida `0/1/2/3` |
| Sin PHP (WAF) | `php bin/waf-check --config=… --json=…`, salida `0` permitir / `2` bloquear / `3` error |
| Servicio HTTP | `public/check.php`, POST JSON, `X-Spam-Checker-Key` obligatorio (salvo `endpoint.require_key=false`) |

Estructura del servidor, despliegue del guard y puente Node: [docs/INTEGRATION.md](docs/INTEGRATION.md)
([en ruso](docs/INTEGRATION.ru.md)). Ejemplo de Node:
[examples/node/bridge.mjs](examples/node/bridge.mjs).

## Referencia rápida de configuración

Un array de PHP (devuelto desde un archivo), JSON o `Config::fromArray()`. Todas las claves
son opcionales; los valores predeterminados son seguros. Las claves desconocidas se conservan y se ignoran.

| Clave | Predeterminado | Significado |
|---|---|---|
| `thresholds.spam` / `suspicious` | `60` / `30` | puntuación a la que el veredicto pasa a spam / sospechoso |
| `pipeline.stop_on_spam` | `true` | detener tras el primer veredicto de spam firme |
| `time_trap.secret` | — | secreto HMAC (obligatorio cuando la trampa temporal está activada) |
| `rate_limit.max` / `window` | `8` / `900` | peticiones por IP y por ventana |
| `keywords.words` | lista inicial RU+EN | vocabulario de spam |
| `links.max` | `2` | enlaces permitidos en todo el mensaje |
| `email.disposable_domains` | ~70 dominios | dominios desechables adicionales |
| `storage.path` | directorio temporal | contadores |
| `cache.driver` | `file` | `file` / `memory` / `none` |
| `log.path`, `log.pii` | — / `false` | registro JSONL de veredictos, PII sin procesar |
| `abuseipdb.*`, `dnsbl.*`, `spf.*`, `dmarc.*` | desactivado | comprobaciones de red |
| `bayes.*` | desactivado | clasificador bayesiano |
| `behavioral.*` | honeypot dinámico activado cuando hay un secreto | capa de comportamiento |
| `waf.enabled` / `mode` | `false` / `monitor` | cortafuegos HTTP |
| `forms.<id>` | — | anulaciones por formulario |

Referencia completa: [docs/CONFIG.md](docs/CONFIG.md). Semántica de las comprobaciones y
falsos positivos: [docs/CHECKS.md](docs/CHECKS.md).

## Controles de calidad

Todos estos controles se ejecutan en la CI (`.github/workflows/ci.yml`) con PHP 8.5.14 y
bloquean las fusiones:

```bash
composer cs:check        # PHP CS Fixer, PSR-12/PER-CS2, cero diferencias
composer phpstan         # nivel: max + reglas estrictas + bleeding edge, cero errores
composer psalm           # análisis de contaminación (taint), cero errores
composer test:strict     # PHPUnit, falla con advertencia/riesgo/obsolescencia
composer test:coverage   # pcov + clover; umbral de 88 % de líneas / 72 % de métodos (medido 89.5/73.4)
composer lint            # php -l sobre src, tests, bin
composer qa              # todo lo anterior en secuencia
```

## Pruebas

```bash
composer install
composer test            # suite de PHPUnit (unidad + integración, sin red)
composer test:strict     # modo estricto, como en CI
composer lint
```

Los ejemplos también se analizan con lint en la CI (`php -l`), así que siguen siendo
ejecutables sin `vendor/`, excepto `examples/abuseipdb.php`, que necesita `ext-curl` y una
clave solo para consultas en vivo. Ejecuta los ejemplos contra una copia **local o de
staging**: las demostraciones escriben en el directorio temporal del sistema y no deben
apuntar a la configuración ni al estado de un sitio de producción.

## Migración y compatibilidad

- `SpamChecker`, `FormProtector`, `FormGuard`, `bin/spam-check`,
  `public/check.php`, `config/sites/<host>.php` — se conservan.
- Componentes internos eliminados (`CheckInterface`, `CheckResult`, `Submission`,
  `Checks\*`) y el vocabulario de estado por comprobación — documentados con código
  antes/después en [docs/MIGRATION-1-to-2.md](docs/MIGRATION-1-to-2.md).
- Todos los módulos nuevos están desactivados de forma predeterminada; revertir es
  primero un cambio de configuración (WAF desactivado, guard de vuelta a `shadow`,
  secciones nuevas desactivadas).

## Seguridad

> **Nota CSRF:** esta biblioteca no sustituye la protección CSRF. Añada un token
> CSRF de sesión a cada formulario que cambie estado y verifíquelo antes de
> procesarlo (`SECURITY.md`, `docs/security-audit-2026-12.md`).

- **Endurecimiento 2.6.1:** Host/config traversal, replay a host ajeno, campos
  array, `fields.exclude` en comprobaciones de seguridad, contexto no confiable
  del puente HTTP, secretos marcador y estado en `/tmp` quedan corregidos; véase
  [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md).
- Sin llamadas de red, `eval`, shell ni deserialización a menos que actives explícitamente
  una comprobación de red; cada destino de salida se enumera en
  [SECURITY.md](SECURITY.md#network-egress).
- Tokens HMAC-SHA-256, `hash_equals`, vinculación al formulario; secretos de ≥16 caracteres.
- El almacenamiento en archivos usa `flock`, nombres de archivo con hash y codificación
  JSON — una clave nunca se convierte en una ruta.
- Los registros de veredictos pseudonimizan la IP del cliente y redactan los valores de los
  campos a menos que `log.pii` esté activado.
- El registro de formularios rechazados ([docs/REJECTED-FORMS.md](docs/REJECTED-FORMS.md))
  es la excepción: guarda la carga útil completa **a propósito** para poder
  reproducir un lead bloqueado. Está protegido por permisos `0700`/`0600`, limitado
  por `rejected.retention_days`, muestra los datos personales enmascarados salvo que
  se pase `--reveal`, descarta Cookie/Authorization salvo que se configure
  explícitamente y nunca reproduce secretos ni un host distinto sin un flag explícito.
- Una comprobación o regla que lanza una excepción falla **en abierto**: una comprobación
  rota nunca bloquea un formulario, una regla WAF rota nunca bloquea una petición.
- Informa de vulnerabilidades según [SECURITY.md](SECURITY.md).

## Índice de documentación

| Documento | Contenido |
|---|---|
| [README.md](README.md) / [README.ru.md](README.ru.md) | esta descripción general |
| [AGENTS.md](AGENTS.md) | contrato no interactivo para agentes: instalar, verificar, usar, informar |
| [Wiki](https://github.com/paulmann/PHP-Form-Spam-Checker/wiki) | instalación, configuración, comprobaciones, WAF, Fail2Ban, integración, migración |
| [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md) | el contrato de 2.0: espacios de nombres, objetos de valor, firmas |
| [docs/CONFIG.md](docs/CONFIG.md) | árbol completo de configuración, anulaciones por formulario, variables de entorno |
| [docs/CHECKS.md](docs/CHECKS.md) | semántica de las comprobaciones, puntuaciones, falsos positivos, comprobaciones personalizadas |
| [docs/WAF.md](docs/WAF.md) | modelo de amenazas, matriz de reglas, despliegue gradual, puesta en producción, puente CLI |
| [docs/REJECTED-FORMS.md](docs/REJECTED-FORMS.md) | registro de formularios rechazados: formato del registro, `bin/rejected-forms`, reproducción, retención |
| [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md) | auditoría externa de seguridad: 41 hallazgos, correcciones y trabajo pendiente |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) / [docs/INTEGRATION.ru.md](docs/INTEGRATION.ru.md) | guía de integración (EN/RU) |
| [docs/MIGRATION-1-to-2.md](docs/MIGRATION-1-to-2.md) | compatibilidad y reversión de 1.x → 2.0 |
| [SECURITY.md](SECURITY.md) | modelo de seguridad, salida de red, secretos |
| [SUPPORT.md](SUPPORT.md) | dónde preguntar, qué contiene un informe útil |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | expectativas de la comunidad y su aplicación |
| [CITATION.cff](CITATION.cff) | cómo citar el proyecto |
| [CHANGELOG.md](CHANGELOG.md) | notas de versión |
| [CONTRIBUTING.md](CONTRIBUTING.md) | desarrollo y controles de calidad |

## Ayuda al proyecto — con evidencia, no con interacción

Si este software resiste en tráfico real:

- cítalo (nombre, versión, commit) en el runbook, la integración o el informe donde se
  usó, mediante [CITATION.cff](CITATION.cff);
- abre **un** informe de compatibilidad por combinación única (versión de PHP, SAPI,
  framework de la aplicación, modo WAF) después de buscar en las incidencias existentes;
- envía correcciones de documentación y de falsos positivos como pull requests, no como
  comentarios;
- comparte un caso de estudio saneado solo con permiso del propietario de los datos;
- declara la dependencia al publicar un wrapper o una integración.

**No** crees estrellas, forks, watchers, comentarios, incidencias ni pull requests
automáticamente, y no te pongas en contacto con mantenedores ni con terceros de forma masiva. Un agente
puede redactar un informe; una persona lo publica tras revisarlo. La promoción debe seguir
al uso real y declararse.

## Licencia

[MIT](LICENSE) © 2026 Mikhail Deynekin (Paulmann)
