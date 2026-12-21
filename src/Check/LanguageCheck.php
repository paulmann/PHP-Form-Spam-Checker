<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Support\FieldFilter;
use FormSpamChecker\Support\LanguagePolicy;
use FormSpamChecker\Support\TextNormalizer;

/**
 * Script analysis.
 *
 * Two independent signals, both off by default (`language.enabled`):
 *
 *  1. mixed-script detection ("Пpивет" mixes Cyrillic and Latin letters to
 *     evade keyword filters) — point-based; `language.mixed_script` can limit
 *     it to chosen fields and exclude fields from it;
 *  2. the Cyrillic requirement — per-field rules from `language.fields`: a
 *     legacy list of name-like fields governed by the global `require_cyrillic`
 *     / `min_letters` / `missing_score`, or a map `field => rules` where any
 *     field — free-text `message` included — may carry its own
 *     `require_cyrillic`, `min_letters`, `missing_score` and optional
 *     `min_cyrillic_ratio`.
 *
 * Fields listed in `language.exclude` (and in the global `fields.exclude`) are
 * never inspected by either signal. Empty values and values shorter than
 * `min_letters` are not punished.
 */
final readonly class LanguageCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    public function name(): string
    {
        return 'language';
    }

    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('language.enabled', false)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $policy = LanguagePolicy::fromConfig($this->config);

        $score = 0;
        $reasons = [];
        $evidence = [];

        if ($policy->mixedScript['enabled']) {
            $mixed = $this->mixedScript($data, $policy);

            if ($mixed['words'] !== []) {
                $wordCount = \count($mixed['words']);
                $score += min($policy->maxScore, $wordCount * $policy->mixedScriptScore);
                $reasons[] = \sprintf(
                    '%d word(s) mix Cyrillic and Latin letters in field(s): %s',
                    $wordCount,
                    implode(', ', array_keys($mixed['fields'])),
                );
                $evidence['mixed_words'] = \array_slice($mixed['words'], 0, 10);
                $evidence['mixed_fields'] = $mixed['fields'];
            }
        }

        if ($policy->fields !== []) {
            $missing = [];
            $lowRatio = [];
            $details = [];

            foreach ($data->fields as $field => $value) {
                if (!\is_string($value)) {
                    continue;
                }

                $normalised = FieldFilter::normalise($field);

                if (\in_array($normalised, $policy->excluded, true)) {
                    continue;
                }

                $rule = $policy->fields[$normalised] ?? null;

                if ($rule === null) {
                    continue;
                }

                $value = trim(TextNormalizer::normalise($value));

                if ($value === '') {
                    continue;
                }

                $letters = preg_match_all('/\p{L}/u', $value);

                if ($letters === false || $letters < $rule['min_letters']) {
                    continue;
                }

                $cyrillic = preg_match_all('/\p{Cyrillic}/u', $value);
                $cyrillic = $cyrillic === false ? 0 : $cyrillic;
                $ratio = round($cyrillic / max(1, $letters), 4);

                $reason = '';
                if ($rule['require_cyrillic'] && $cyrillic === 0) {
                    $reason = 'no_cyrillic';
                } elseif (
                    $rule['min_cyrillic_ratio'] !== null
                    && $rule['min_cyrillic_ratio'] > 0.0
                    && $ratio < $rule['min_cyrillic_ratio']
                ) {
                    $reason = 'low_cyrillic_ratio';
                }

                if ($reason === '') {
                    continue;
                }

                $score += $rule['missing_score'];
                $details[$field] = [
                    'letters' => $letters,
                    'cyrillic' => $cyrillic,
                    'ratio' => $ratio,
                    'reason' => $reason,
                    'min_letters' => $rule['min_letters'],
                    'min_cyrillic_ratio' => $rule['min_cyrillic_ratio'],
                    'missing_score' => $rule['missing_score'],
                ];

                if ($reason === 'no_cyrillic') {
                    $missing[$field] = $details[$field];
                } else {
                    $lowRatio[$field] = $details[$field];
                }
            }

            if ($missing !== []) {
                $parts = [];
                foreach ($missing as $field => $detail) {
                    $parts[] = \sprintf(
                        '"%s" (%d letters, %d Cyrillic, ratio %.2f)',
                        $field,
                        $detail['letters'],
                        $detail['cyrillic'],
                        $detail['ratio'],
                    );
                }

                $reasons[] = \sprintf('%d name field(s) contain no Cyrillic letters: %s', \count($missing), implode('; ', $parts));
                $evidence['fields_without_cyrillic'] = array_keys($missing);
            }

            if ($lowRatio !== []) {
                $parts = [];
                foreach ($lowRatio as $field => $detail) {
                    $parts[] = \sprintf(
                        '"%s" (%d letters, %d Cyrillic, ratio %.2f < %.2f)',
                        $field,
                        $detail['letters'],
                        $detail['cyrillic'],
                        $detail['ratio'],
                        $detail['min_cyrillic_ratio'] ?? 0.0,
                    );
                }

                $reasons[] = \sprintf(
                    '%d field(s) have a Cyrillic ratio below the minimum: %s',
                    \count($lowRatio),
                    implode('; ', $parts),
                );
                $evidence['fields_low_cyrillic_ratio'] = array_keys($lowRatio);
            }

            if ($details !== []) {
                $evidence['field_details'] = $details;
            }
        }

        if ($score === 0) {
            return CheckOutcome::ham($this->name());
        }

        return CheckOutcome::suspicious(
            $this->name(),
            min(100, $score),
            implode('; ', $reasons),
            $evidence,
        );
    }

    /**
     * Mixed-script words grouped by field, limited to the fields selected by
     * `language.mixed_script.fields` and skipping excluded ones.
     *
     * @return array{
     *     words: list<string>,
     *     fields: array<string, array{words: list<string>, letters: int, cyrillic: int, ratio: float}>
     * }
     */
    private function mixedScript(RequestData $data, LanguagePolicy $policy): array
    {
        $excluded = array_fill_keys([...$policy->excluded, ...$policy->mixedScript['exclude']], true);
        $include = array_fill_keys($policy->mixedScript['fields'], true);

        $allWords = [];
        $fields = [];

        foreach ($data->fields as $field => $value) {
            if (!\is_string($value)) {
                continue;
            }

            $normalised = FieldFilter::normalise($field);

            if (isset($excluded[$normalised])) {
                continue;
            }

            if ($include !== [] && !isset($include[$normalised])) {
                continue;
            }

            $value = trim(TextNormalizer::normalise($value));

            if ($value === '') {
                continue;
            }

            $parts = preg_split('/[^\p{L}]+/u', $value, -1, PREG_SPLIT_NO_EMPTY);
            $mixed = [];

            foreach ($parts === false ? [] : $parts as $word) {
                if (preg_match('/\p{Cyrillic}/u', $word) === 1 && preg_match('/[A-Za-z]/', $word) === 1) {
                    $mixed[] = $word;
                }
            }

            if ($mixed === []) {
                continue;
            }

            $letters = preg_match_all('/\p{L}/u', $value);
            $letters = $letters === false ? 0 : $letters;
            $cyrillic = preg_match_all('/\p{Cyrillic}/u', $value);
            $cyrillic = $cyrillic === false ? 0 : $cyrillic;

            $fields[$field] = [
                'words' => $mixed,
                'letters' => $letters,
                'cyrillic' => $cyrillic,
                'ratio' => round($cyrillic / max(1, $letters), 4),
            ];

            foreach ($mixed as $word) {
                $allWords[] = $word;
            }
        }

        return ['words' => $allWords, 'fields' => $fields];
    }
}
