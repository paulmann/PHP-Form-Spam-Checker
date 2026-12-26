<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Support\Patterns;
use FormSpamChecker\Support\TextNormalizer;
use InvalidArgumentException;
use Override;

/**
 * SQL-injection signatures: strong patterns are hard Spam, weak fragments are
 * only scored.
 */
final readonly class SqlInjectionCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    #[Override]
    public function name(): string
    {
        return 'sql_injection';
    }

    /**
     * @throws InvalidArgumentException
     */
    #[Override]
    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('sql_injection.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $exclude = [];
        /** @var mixed $field */
        foreach ($this->config->array('sql_injection.exclude', []) as $field) {
            if (\is_string($field) && $field !== '') {
                $exclude[] = $field;
            }
        }

        $variantsByField = [];
        foreach ($data->content($exclude) as $field => $value) {
            $normalised = TextNormalizer::normalise($value);
            if ($normalised !== '') {
                $variantsByField[$field] = TextNormalizer::urlVariants($normalised);
            }
        }

        if ($variantsByField === []) {
            return CheckOutcome::ham($this->name(), 'no text to scan');
        }

        $pregFailed = false;
        $spamScore = max(1, min(100, $this->config->int('sql_injection.spam_score', 100)));
        $suspiciousScore = max(1, min(100, $this->config->int('sql_injection.suspicious_score', 40)));

        foreach (Patterns::sqlStrongPatterns() as $pattern) {
            foreach ($variantsByField as $field => $variants) {
                foreach ($variants as $variant) {
                    $result = @preg_match($pattern, $variant, $matches);

                    if ($result === 1) {
                        return CheckOutcome::spam(
                            $this->name(),
                            'SQL-injection signature detected',
                            ['pattern' => $pattern, 'match' => mb_substr($matches[0] ?? '', 0, 120), 'field' => $field],
                            $spamScore,
                        );
                    }

                    if ($result === false) {
                        $pregFailed = true;
                    }
                }
            }
        }

        foreach (Patterns::sqlWeakPatterns() as $pattern) {
            foreach ($variantsByField as $field => $variants) {
                foreach ($variants as $variant) {
                    $result = @preg_match($pattern, $variant, $matches);

                    if ($result === 1) {
                        return CheckOutcome::suspicious(
                            $this->name(),
                            $suspiciousScore,
                            'possible SQL fragment in text',
                            ['pattern' => $pattern, 'match' => mb_substr($matches[0] ?? '', 0, 120), 'field' => $field],
                        );
                    }

                    if ($result === false) {
                        $pregFailed = true;
                    }
                }
            }
        }

        if ($pregFailed) {
            return CheckOutcome::suspicious(
                $this->name(),
                $suspiciousScore,
                'regex evaluation failed; input cannot be cleared',
            );
        }

        return CheckOutcome::ham($this->name());
    }
}
