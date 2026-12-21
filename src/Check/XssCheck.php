<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Support\Patterns;
use FormSpamChecker\Support\TextNormalizer;

/**
 * XSS signatures: executable markup and JavaScript URIs are hard Spam; encoded
 * variants are only scored because entity-encoded brackets occur in prose.
 */
final readonly class XssCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    public function name(): string
    {
        return 'xss';
    }

    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('xss.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $exclude = [];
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

        foreach (Patterns::xssStrongPatterns() as $pattern) {
            foreach ($variants as $variant) {
                $result = @preg_match($pattern, $variant, $matches);

                if ($result === 1) {
                    return new CheckOutcome(
                        $this->name(),
                        CheckStatus::SPAM,
                        $this->config->int('xss.spam_score', 100),
                        'XSS signature detected',
                        ['pattern' => $pattern, 'match' => mb_substr($matches[0] ?? '', 0, 120)],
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
                        $this->config->int('xss.suspicious_score', 45),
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
                $this->config->int('xss.suspicious_score', 45),
                'regex evaluation failed; input cannot be cleared',
            );
        }

        return CheckOutcome::ham($this->name());
    }
}
