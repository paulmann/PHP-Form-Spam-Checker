<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Support\FieldFilter;
use FormSpamChecker\Support\TextNormalizer;
use InvalidArgumentException;
use Override;

/**
 * Spam-keyword scoring over the submitted text.
 *
 * Multibyte and case-insensitive. Never a hard Spam verdict: keywords are a
 * signal and the pipeline threshold decides, so a B2B message that mentions an
 * unfortunate word is not blocked by this check alone.
 */
final readonly class KeywordCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    #[Override]
    public function name(): string
    {
        return 'keywords';
    }

    /**
     * @throws InvalidArgumentException
     */
    #[Override]
    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('keywords.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $content = FieldFilter::forCheck($this->config, 'keywords', 'keywords.scan_fields')->select($data, $this->config);

        if ($content === []) {
            return CheckOutcome::ham($this->name(), 'no text to scan');
        }

        $raw = implode("\n", $content);
        $folded = TextNormalizer::foldConfusables($raw);
        $hits = [];
        $perHit = max(1, $this->config->int('keywords.per_hit', 12));
        $pregFailed = false;

        foreach ($this->config->array('keywords.words', []) as $word) {
            if (!\is_string($word) || $word === '') {
                continue;
            }

            $needle = TextNormalizer::foldConfusables($word);

            if ($needle === '') {
                continue;
            }

            $count = substr_count($folded, $needle);
            if ($count > 0) {
                $hits[$word] = $count;
            }
        }

        foreach ($this->config->array('keywords.patterns', []) as $pattern) {
            if (!\is_string($pattern) || $pattern === '') {
                continue;
            }

            $onFolded = @preg_match($pattern, $folded);
            $onRaw = $onFolded === 1 ? 0 : @preg_match($pattern, $raw);

            if ($onFolded === 1 || $onRaw === 1) {
                $hits['regex:' . $pattern] = 1;
            } elseif ($onFolded === false || $onRaw === false) {
                $pregFailed = true;
            }
        }

        if ($pregFailed && $hits === []) {
            return CheckOutcome::suspicious(
                $this->name(),
                $perHit,
                'regex evaluation failed; keyword check cannot clear the text',
            );
        }

        if ($hits === []) {
            return CheckOutcome::ham($this->name());
        }

        $total = array_sum($hits);
        $maxScore = min(100, max(1, $this->config->int('keywords.max_score', 90)));
        $score = min($maxScore, $total * $perHit);

        return CheckOutcome::suspicious(
            $this->name(),
            max(1, $score),
            \sprintf('%d spam keyword hit(s): %s', $total, implode(', ', array_keys($hits))),
            ['hits' => $hits],
        );
    }
}
