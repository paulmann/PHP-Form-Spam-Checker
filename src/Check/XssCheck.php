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
 * XSS signatures: executable markup and JavaScript URIs are hard Spam; encoded
 * variants are only scored because entity-encoded brackets occur in prose.
 */
final readonly class XssCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    #[Override]
    public function name(): string
    {
        return 'xss';
    }

    /**
     * @throws InvalidArgumentException
     */
    #[Override]
    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('xss.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $exclude = [];
        /** @var mixed $field */
        foreach ($this->config->array('xss.exclude', []) as $field) {
            if (\is_string($field) && $field !== '') {
                $exclude[] = $field;
            }
        }

        $text = TextNormalizer::normalise($data->text($exclude));

        if ($text === '') {
            return CheckOutcome::ham($this->name(), 'no text to scan');
        }

        $variants = TextNormalizer::urlVariants($text);
        $pregFailed = false;
        $spamScore = max(1, min(100, $this->config->int('xss.spam_score', 100)));
        $suspiciousScore = max(1, min(100, $this->config->int('xss.suspicious_score', 45)));

        foreach (Patterns::xssStrongPatterns() as $pattern) {
            foreach ($variants as $variant) {
                $result = @preg_match($pattern, $variant, $matches);

                if ($result === 1) {
                    return CheckOutcome::spam(
                        $this->name(),
                        'XSS signature detected',
                        ['pattern' => $pattern, 'match' => mb_substr($matches[0] ?? '', 0, 120)],
                        $spamScore,
                    );
                }

                if ($result === false) {
                    $pregFailed = true;
                }
            }
        }

        foreach (Patterns::xssWeakPatterns() as $pattern) {
            foreach ($variants as $variant) {
                $result = @preg_match($pattern, $variant, $matches);

                if ($result === 1) {
                    return CheckOutcome::suspicious(
                        $this->name(),
                        $suspiciousScore,
                        'possible encoded XSS payload',
                        ['pattern' => $pattern, 'match' => mb_substr($matches[0] ?? '', 0, 120)],
                    );
                }

                if ($result === false) {
                    $pregFailed = true;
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
