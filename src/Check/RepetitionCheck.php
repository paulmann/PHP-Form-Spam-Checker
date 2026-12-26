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
 * Repetition heuristics: keyboard mashing and duplicated words are typical of
 * automated payloads and low-effort spam.
 */
final readonly class RepetitionCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    #[Override]
    public function name(): string
    {
        return 'repetition';
    }

    /**
     * @throws InvalidArgumentException
     */
    #[Override]
    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('repetition.enabled', true)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $text = TextNormalizer::normalise(implode("\n", FieldFilter::forCheck($this->config, 'repetition')->select($data, $this->config)));

        if ($text === '') {
            return CheckOutcome::ham($this->name(), 'no text to scan');
        }

        $hits = 0;
        $evidence = [];
        $maxScore = min(100, max(1, $this->config->int('repetition.max_score', 60)));
        $perHit = max(1, $this->config->int('repetition.score', 25));

        $minRun = max(3, $this->config->int('repetition.min_run', 12));
        $runs = preg_match_all('/(\S)\1{' . ($minRun - 1) . ',}/u', $text, $matches);
        if ($runs === false) {
            return CheckOutcome::suspicious(
                $this->name(),
                min($maxScore, $perHit),
                'regex evaluation failed; repetition check cannot clear the text',
            );
        }
        if ($runs > 0) {
            $hits += $runs;
            $evidence['runs'] = \array_slice($matches[0], 0, 5);
        }

        $minRepeats = max(2, $this->config->int('repetition.min_word_repeats', 4));
        $words = preg_split('/\s+/u', mb_strtolower($text), -1, PREG_SPLIT_NO_EMPTY);
        // array_count_values() uses each word as an array key; PHP turns numeric
        // string keys into integers, so normalise the key before measuring it.
        $frequencies = array_count_values($words === false ? [] : $words);

        foreach ($frequencies as $word => $count) {
            $wordText = self::wordText($word);
            if ($count >= $minRepeats && mb_strlen($wordText) > 2) {
                $hits++;
                $evidence['repeated_words'][$wordText] = $count;
            }
        }

        if ($hits === 0) {
            return CheckOutcome::ham($this->name());
        }

        return CheckOutcome::suspicious(
            $this->name(),
            min($maxScore, $hits * $perHit),
            \sprintf('%d repetition pattern(s)', $hits),
            $evidence,
        );
    }

    /**
     * Normalise a word key: array_count_values() turns numeric words into int keys.
     */
    private static function wordText(int|string $word): string
    {
        return (string) $word;
    }
}
