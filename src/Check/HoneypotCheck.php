<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Behavioral\Honeypot;
use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;

/**
 * Static honeypot: fields hidden with CSS that a human never fills.
 *
 * Any non-empty value is conclusive evidence of automation, therefore a hard
 * Spam verdict — with one exception: when the value duplicates a real field's
 * value (the browser or a password manager autofilled the hidden input with
 * the e-mail address), the finding is ignored unless `honeypot.autofill_guard`
 * is disabled. The dynamic variant lives in DynamicHoneypotCheck.
 *
 * The checked names are `honeypot.fields` (rendered when the dynamic honeypot
 * is off) plus the legacy server-only traps `honeypot.traps` (`website`).
 */
final readonly class HoneypotCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    public function name(): string
    {
        return 'honeypot';
    }

    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('honeypot.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $honeypot = new Honeypot($this->config);
        $names = [];

        foreach ([...$this->config->array('honeypot.fields', []), ...$honeypot->trapFields()] as $field) {
            if (\is_string($field) && $field !== '' && !\in_array($field, $names, true)) {
                $names[] = $field;
            }
        }

        $filled = [];
        $ignored = [];

        foreach ($names as $field) {
            if (!$data->hasField($field)) {
                continue;
            }

            $value = $data->field($field);

            if ($value === '') {
                continue;
            }

            $source = $honeypot->autofillSource($data, $field);

            if ($source !== null) {
                $ignored[$field] = $source;
                continue;
            }

            $filled[$field] = mb_substr($value, 0, 80);
        }

        if ($filled === []) {
            if ($ignored !== []) {
                return CheckOutcome::ham(
                    $this->name(),
                    \sprintf(
                        'honeypot value duplicates field "%s" (autofill ignored)',
                        implode(', ', array_unique(array_values($ignored))),
                    ),
                    ['autofill_ignored' => $ignored],
                );
            }

            return CheckOutcome::ham($this->name(), 'honeypot empty');
        }

        $evidence = ['fields' => $filled];

        if ($ignored !== []) {
            $evidence['autofill_ignored'] = $ignored;
        }

        return new CheckOutcome(
            $this->name(),
            CheckStatus::SPAM,
            $this->config->int('honeypot.score', 100),
            \sprintf('honeypot field filled: %s', implode(', ', array_keys($filled))),
            $evidence,
        );
    }
}
