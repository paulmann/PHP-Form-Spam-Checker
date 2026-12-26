<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Support\FieldFilter;
use FormSpamChecker\Support\Patterns;
use InvalidArgumentException;
use Override;

/**
 * E-mail quality: syntax and disposable domains.
 */
final readonly class EmailCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    #[Override]
    public function name(): string
    {
        return 'email';
    }

    /**
     * @throws InvalidArgumentException
     */
    #[Override]
    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('email.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $disposable = Patterns::disposableDomains();
        /** @var mixed $domain */
        foreach ($this->config->array('email.disposable_domains', []) as $domain) {
            if (\is_string($domain) && $domain !== '') {
                $disposable[] = mb_strtolower($domain);
            }
        }

        $configuredFields = $this->config->array('email.fields', []);
        /** @var mixed $singleField */
        $singleField = $this->config->get('email.fields');
        if (\is_string($singleField) && trim($singleField) !== '') {
            $configuredFields = [$singleField];
        }

        $normalisedFields = [];
        foreach (array_keys($data->fields) as $actualField) {
            $key = self::fieldKey($actualField);
            if ($key !== '') {
                $normalisedFields[FieldFilter::normalise($key)] = $key;
            }
        }

        $score = 0;
        $reasons = [];
        $findings = [];

        foreach ($configuredFields as $field) {
            if (!\is_string($field) || $field === '') {
                continue;
            }

            $actual = $normalisedFields[FieldFilter::normalise($field)] ?? null;
            if ($actual === null) {
                continue;
            }

            $value = $data->field($actual);
            if ($value === '') {
                continue;
            }

            if (filter_var($value, FILTER_VALIDATE_EMAIL) === false) {
                $score += max(0, $this->config->int('email.invalid_score', 40));
                $reasons[] = \sprintf('invalid e-mail in field "%s"', $actual);
                $findings[] = ['field' => $actual, 'reason' => 'invalid'];
                continue;
            }

            $at = strrpos($value, '@');
            if ($at === false) {
                continue;
            }

            $domain = mb_strtolower(substr($value, $at + 1));
            foreach ($disposable as $candidate) {
                if ($domain === $candidate || str_ends_with($domain, '.' . $candidate)) {
                    $score += max(0, $this->config->int('email.disposable_score', 70));
                    $reasons[] = \sprintf('disposable e-mail domain "%s" in field "%s"', $domain, $actual);
                    $findings[] = ['field' => $actual, 'reason' => 'disposable', 'domain' => $domain];
                    break;
                }
            }
        }

        if ($findings === []) {
            return CheckOutcome::ham($this->name(), 'e-mail addresses look valid');
        }

        return CheckOutcome::suspicious(
            $this->name(),
            min(100, $score),
            implode('; ', array_unique($reasons)),
            ['findings' => $findings],
        );
    }

    /**
     * PHP stores numeric-string keys of $_POST as int despite the
     * array<string, mixed> contract, so the runtime check stays.
     */
    private static function fieldKey(mixed $key): string
    {
        return \is_string($key) ? $key : '';
    }
}
