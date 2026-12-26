<?php

declare(strict_types=1);

namespace FormSpamChecker\Behavioral;

use FormSpamChecker\Config;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Support\EmailAddress;
use FormSpamChecker\Support\SecretStrength;
use NoDiscard;

/**
 * Dynamic honeypot: the field name is derived from the form id and the current
 * hour, so a static list of "known" honeypot names is useless to a bot.
 *
 * Name derivation:
 *
 *     prefix . substr(HMAC-SHA-256(secret, "formId|hourBucket"), 0, 12)
 *
 * where `hourBucket = intdiv(now, 3600)`. The previous bucket is accepted too,
 * because a form rendered at 12:59 and submitted at 13:00 is legitimate.
 *
 * When the configured secret is shorter than 16 characters the HMAC step is
 * replaced by a plain SHA-256 of the same input: the resulting names are stable
 * and still non-obvious, but they are not bound to a secret. `isConfigured()`
 * reports this state so the check can fail open with a configuration error.
 */
final readonly class Honeypot
{
    public const SECRET_MIN_LENGTH = 16;
    public const BUCKET_SECONDS = 3600;
    public const TOKEN_LENGTH = 12;

    /**
     * Shortest honeypot value considered a duplicate of a real field when the
     * autofill guard compares values ("1" or "ok" match too many fields).
     */
    public const AUTOFILL_MIN_LENGTH = 3;

    private const DEFAULT_PREFIX = '_hp_';

    public function __construct(private Config $config) {}

    /**
     * Hidden field name for the current hour bucket.
     */
    #[NoDiscard]
    public function fieldName(string $formId, ?int $now = null): string
    {
        return $this->fieldNameForBucket($formId, $this->bucket($now ?? time()));
    }

    /**
     * Field names accepted right now: the current bucket and the previous one.
     *
     * @return list<string>
     */
    public function candidates(string $formId, ?int $now = null): array
    {
        $bucket = $this->bucket($now ?? time());

        return [
            $this->fieldNameForBucket($formId, $bucket),
            $this->fieldNameForBucket($formId, $bucket - 1),
        ];
    }

    /**
     * Inspect a submission: return the name of the filled honeypot field, or
     * null when no honeypot field carries a value.
     *
     * The time comes from the request snapshot (`RequestData::timestamp()`), so
     * callers can inject a deterministic clock.
     */
    public function verify(RequestData $data, string $formId): ?string
    {
        foreach ($this->candidates($formId, $data->timestamp()) as $name) {
            if ($data->hasField($name) && $data->field($name) !== '') {
                return $name;
            }
        }

        foreach ($this->checkedStaticFields() as $name) {
            if ($data->hasField($name) && $data->field($name) !== '') {
                return $name;
            }
        }

        return null;
    }

    /**
     * The non-honeypot field whose value the filled honeypot copies, or null.
     *
     * Browsers and password managers sometimes fill hidden text inputs with the
     * value of a real field — most often the e-mail address (the 2026-12
     * level2.ru incident: `website` and `_fs_hp` received the entered e-mail).
     * Such a duplicate is autofill, not a bot: when `honeypot.autofill_guard`
     * is on (the default) the checks ignore the filled honeypot in that case.
     * Values shorter than AUTOFILL_MIN_LENGTH are never treated as duplicates.
     */
    public function autofillSource(RequestData $data, string $honeypotField): ?string
    {
        if (!$this->config->bool('honeypot.autofill_guard', true)) {
            return null;
        }

        $value = $data->field($honeypotField);

        if ($value === '' || mb_strlen($value, 'UTF-8') < self::AUTOFILL_MIN_LENGTH) {
            return null;
        }

        if (!self::looksLikeAutofillValue($value)) {
            return null;
        }

        $needle = mb_strtolower($value, 'UTF-8');
        $honeypotNames = array_fill_keys($this->checkedStaticFields(), true);
        $honeypotNames[$honeypotField] = true;
        $prefix = $this->prefix();

        foreach ($data->fields as $name => $raw) {
            if (!self::isFieldName($name) || !\is_string($raw)) {
                continue;
            }

            if (isset($honeypotNames[$name]) || str_starts_with($name, $prefix)) {
                continue;
            }

            $candidate = trim($raw);

            if ($candidate === '') {
                continue;
            }

            if (!self::looksLikeAutofillValue($candidate)) {
                continue;
            }

            if (mb_strtolower($candidate, 'UTF-8') === $needle) {
                return $name;
            }
        }

        return null;
    }

    /**
     * PHP stores numeric-string keys of $_POST as int despite the
     * array<string, mixed> contract, so the runtime check stays.
     */
    private static function isFieldName(mixed $name): bool
    {
        return \is_string($name);
    }

    /**
     * Only e-mail- or phone-shaped values are plausible browser autofill; a
     * duplicated arbitrary string (bot-groomed input) keeps the honeypot armed.
     */
    private static function looksLikeAutofillValue(string $value): bool
    {
        if (EmailAddress::fromValue($value) !== '') {
            return true;
        }

        return preg_match('/^\+?[0-9][0-9\s().-]{6,}$/', trim($value)) === 1;
    }

    /**
     * Static honeypot names that are checked, including server-only traps.
     *
     * @return list<string>
     */
    public function checkedStaticFields(): array
    {
        return array_values(array_unique([...$this->staticFields(), ...$this->trapFields()]));
    }

    /**
     * Legacy server-only honeypot traps (`honeypot.traps`): checked when a bot
     * posts them, but never rendered by FormProtector.
     *
     * @return list<string>
     */
    public function trapFields(): array
    {
        $fields = [];

        /** @var mixed $field */
        foreach ($this->config->array('honeypot.traps', []) as $field) {
            if (\is_string($field) && $field !== '') {
                $fields[] = $field;
            }
        }

        return array_values(array_unique($fields));
    }

    /**
     * Configured static honeypot names, used when the dynamic mode is off.
     *
     * `behavioral.honeypot.static` is the 2.0 key; `honeypot.fields` is the
     * 1.x static list and stays supported for existing configurations.
     *
     * @return list<string>
     */
    public function staticFields(): array
    {
        $fields = [];
        $configured = $this->config->array('behavioral.honeypot.static', []);

        if ($configured === []) {
            $configured = $this->config->array('honeypot.fields', []);
        }

        /** @var mixed $field */
        foreach ($configured as $field) {
            if (\is_string($field) && $field !== '') {
                $fields[] = $field;
            }
        }

        return array_values(array_unique($fields));
    }

    public function prefix(): string
    {
        $prefix = $this->config->string('behavioral.honeypot.field_prefix', self::DEFAULT_PREFIX);

        return $prefix !== '' ? $prefix : self::DEFAULT_PREFIX;
    }

    public function secret(): string
    {
        $secret = $this->config->string('behavioral.honeypot.secret');

        if ($secret !== '' && SecretStrength::isPlaceholder($secret)) {
            $secret = '';
        }

        if ($secret === '') {
            // The shared deployment secret is a reasonable default: a site
            // that signs its time-trap tokens already has a strong secret, and
            // reusing it turns the rotating honeypot on without extra
            // configuration (the same fallback JsChallenge uses; documented
            // since 2.0 but missing in the code until 2.5.0).
            $secret = $this->config->string('time_trap.secret');
            if (SecretStrength::isPlaceholder($secret)) {
                return '';
            }
        } else {
            SecretStrength::warnOnce('behavioral.honeypot.secret', $secret);
        }

        return $secret;
    }

    /**
     * Whether the dynamic derivation is bound to a proper secret.
     */
    public function isConfigured(): bool
    {
        return mb_strlen($this->secret(), 'UTF-8') >= self::SECRET_MIN_LENGTH;
    }

    public function bucket(int $now): int
    {
        return intdiv($now, self::BUCKET_SECONDS);
    }

    private function fieldNameForBucket(string $formId, int $bucket): string
    {
        $material = $formId . '|' . $bucket;
        $secret = $this->secret();

        $token = mb_strlen($secret, 'UTF-8') >= self::SECRET_MIN_LENGTH
            ? substr(hash_hmac('sha256', $material, $secret), 0, self::TOKEN_LENGTH)
            : substr(hash('sha256', 'honeypot|' . $material), 0, self::TOKEN_LENGTH);

        return $this->prefix() . $token;
    }
}
