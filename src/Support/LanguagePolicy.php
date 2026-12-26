<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

use FormSpamChecker\Config;

/**
 * Validated view of the `language` configuration section.
 *
 * The section has two independent signals:
 *
 *  1. mixed-script detection — a word that mixes Cyrillic and Latin letters
 *     ("Пpивет"); optionally limited to chosen fields;
 *  2. the Cyrillic requirement — per-field rules resolved from `language.fields`:
 *     either the legacy list of field names (the global `require_cyrillic`,
 *     `min_letters` and `missing_score` apply to all of them) or a map
 *     `field => ['require_cyrillic' => bool, 'min_letters' => int,
 *     'missing_score' => int, 'min_cyrillic_ratio' => ?float]`.
 *
 * Invalid values never make the check throw: the offending rule is dropped or
 * corrected to a safe default, a warning is collected and logged once per
 * process, and the check keeps running fail-open.
 */
final class LanguagePolicy
{
    /**
     * Built-in name-like fields, used when the legacy list of `language.fields`
     * is empty: the 2.3.0 behaviour is kept for configurations that relied on it.
     *
     * @var list<string>
     */
    public const array DEFAULT_NAME_FIELDS = [
        'name', 'fio', 'fullname', 'full_name', 'firstname', 'first_name',
        'lastname', 'last_name', 'surname', 'secondname', 'second_name',
        'middlename', 'middle_name', 'family', 'givenname', 'given_name',
        'имя', 'фамилия', 'фио',
    ];

    /**
     * Warnings already written to error_log in this process.
     *
     * @var array<string, true>
     */
    private static array $reported = [];

    /**
     * @param array<string, array{require_cyrillic: bool, min_letters: int, missing_score: int, min_cyrillic_ratio: float|null, configured_as: string}> $fields      keyed by normalised field name
     * @param array{enabled: bool, fields: list<string>, exclude: list<string>}                                                                         $mixedScript
     * @param list<string>                                                                                                                              $excluded    normalised names no language rule may inspect
     * @param list<string>                                                                                                                              $warnings
     */
    private function __construct(
        public readonly bool $enabled,
        public readonly int $mixedScriptScore,
        public readonly int $maxScore,
        public readonly array $fields,
        public readonly array $mixedScript,
        public readonly array $excluded,
        public readonly array $warnings,
        public readonly bool $fieldsIsMap,
    ) {}

    /**
     * Resolve and validate the policy. Warnings are logged through error_log()
     * once per unique message and process; pass `$logWarnings = false` to only
     * collect them (bin/spam-doctor reports them itself).
     */
    public static function fromConfig(Config $config, bool $logWarnings = true): self
    {
        $warnings = [];

        $enabled = self::boolValue($config, 'language.enabled', false, $warnings);
        $globalRequire = self::boolValue($config, 'language.require_cyrillic', false, $warnings);

        $minLetters = 2;
        /** @var mixed $minLettersRaw */
        $minLettersRaw = $config->get('language.min_letters', 2);
        if (\is_int($minLettersRaw) && $minLettersRaw >= 1) {
            $minLetters = $minLettersRaw;
        } elseif (\is_string($minLettersRaw) && ctype_digit($minLettersRaw) && (int) $minLettersRaw >= 1) {
            $minLetters = (int) $minLettersRaw;
        } else {
            $warnings[] = \sprintf(
                'language.min_letters must be an integer >= 1, %s given; using %d',
                self::describe($minLettersRaw),
                $minLetters,
            );
        }

        $missingScore = 40;
        /** @var mixed $missingScoreRaw */
        $missingScoreRaw = $config->get('language.missing_score', 40);
        if (\is_int($missingScoreRaw) && $missingScoreRaw >= 0 && $missingScoreRaw <= 100) {
            $missingScore = $missingScoreRaw;
        } else {
            $warnings[] = \sprintf(
                'language.missing_score must be an integer between 0 and 100, %s given; using %d',
                self::describe($missingScoreRaw),
                $missingScore,
            );
        }

        $mixedScriptScore = 20;
        /** @var mixed $mixedScoreRaw */
        $mixedScoreRaw = $config->get('language.mixed_script_score', 20);
        if (\is_int($mixedScoreRaw) && $mixedScoreRaw >= 1) {
            $mixedScriptScore = $mixedScoreRaw;
        } else {
            $warnings[] = \sprintf(
                'language.mixed_script_score must be an integer >= 1, %s given; using %d',
                self::describe($mixedScoreRaw),
                $mixedScriptScore,
            );
        }

        $maxScore = 40;
        /** @var mixed $maxScoreRaw */
        $maxScoreRaw = $config->get('language.max_score', 40);
        if (\is_int($maxScoreRaw) && $maxScoreRaw >= 1) {
            $maxScore = min(100, $maxScoreRaw);
            if ($maxScoreRaw > 100) {
                $warnings[] = \sprintf(
                    'language.max_score must be an integer between 1 and 100, %d given; using 100',
                    $maxScoreRaw,
                );
            }
        } else {
            $warnings[] = \sprintf(
                'language.max_score must be an integer between 1 and 100, %s given; using %d',
                self::describe($maxScoreRaw),
                $maxScore,
            );
        }

        /** @var mixed $rawFields */
        $rawFields = $config->get('language.fields', []);
        $fieldsConfigInvalid = false;

        if (!\is_array($rawFields)) {
            $warnings[] = \sprintf(
                'language.fields must be a list of field names or a map of field => rules, %s given; field checks are disabled',
                self::describe($rawFields),
            );
            $fieldsConfigInvalid = true;
            $rawFields = [];
        }

        $fieldsIsMap = !array_is_list($rawFields);
        $fields = [];

        if (!$fieldsIsMap) {
            /** @var list<mixed> $rawFields */
            $names = $rawFields === [] && !$fieldsConfigInvalid ? self::DEFAULT_NAME_FIELDS : $rawFields;

            foreach ($names as $item) {
                if (!\is_string($item) || trim($item) === '') {
                    $warnings[] = \sprintf(
                        'language.fields entries must be non-empty field names, %s ignored',
                        self::describe($item),
                    );
                    continue;
                }

                $normalisedField = FieldFilter::normalise($item);
                if ($normalisedField === '') {
                    $warnings[] = \sprintf(
                        'language.fields entries must be non-empty field names, %s ignored',
                        self::describe($item),
                    );
                    continue;
                }

                $fields[$normalisedField] = [
                    'require_cyrillic' => $globalRequire,
                    'min_letters' => $minLetters,
                    'missing_score' => $missingScore,
                    'min_cyrillic_ratio' => null,
                    'configured_as' => $item,
                ];
            }
        } else {
            /** @var mixed $ruleRaw */
            foreach ($rawFields as $name => $ruleRaw) {
                if (!\is_string($name) || trim($name) === '') {
                    $warnings[] = \sprintf(
                        'language.fields keys must be non-empty field names, %s ignored',
                        self::describe($name),
                    );
                    continue;
                }

                $normalisedField = FieldFilter::normalise($name);
                if ($normalisedField === '') {
                    $warnings[] = \sprintf(
                        'language.fields keys must be non-empty field names, %s ignored',
                        self::describe($name),
                    );
                    continue;
                }

                $rule = self::parseRule($name, $ruleRaw, $globalRequire, $minLetters, $missingScore, $warnings);

                if ($rule !== null) {
                    $fields[$normalisedField] = $rule;
                }
            }
        }

        // A rule that neither requires Cyrillic nor sets a ratio cannot fire.
        $fields = array_filter(
            $fields,
            static fn(array $rule): bool => $rule['require_cyrillic']
                || ($rule['min_cyrillic_ratio'] !== null && $rule['min_cyrillic_ratio'] > 0.0),
        );

        $excluded = [];
        foreach ($config->excludedFields() as $name) {
            $excluded[FieldFilter::normalise($name)] = true;
        }

        /** @var mixed $languageExcludeRaw */
        $languageExcludeRaw = $config->get('language.exclude', []);
        if (!\is_array($languageExcludeRaw)) {
            $warnings[] = \sprintf(
                'language.exclude must be a list of field names, %s given; ignored',
                self::describe($languageExcludeRaw),
            );
            $languageExcludeRaw = [];
        }

        /** @var mixed $item */
        foreach ($languageExcludeRaw as $item) {
            if (!\is_string($item) || trim($item) === '') {
                $warnings[] = \sprintf(
                    'language.exclude entries must be non-empty field names, %s ignored',
                    self::describe($item),
                );
                continue;
            }

            $excluded[FieldFilter::normalise($item)] = true;
        }

        $mixedScript = self::mixedScript($config, $warnings);

        foreach ($warnings as $warning) {
            $key = hash('sha256', $warning);
            if (isset(self::$reported[$key])) {
                continue;
            }

            self::$reported[$key] = true;
            if ($logWarnings) {
                error_log('[language] configuration: ' . $warning);
            }
        }

        return new self(
            enabled: $enabled,
            mixedScriptScore: $mixedScriptScore,
            maxScore: $maxScore,
            fields: $fields,
            mixedScript: $mixedScript,
            excluded: array_keys($excluded),
            warnings: $warnings,
            fieldsIsMap: $fieldsIsMap,
        );
    }

    /**
     * Machine-friendly view of the resolved policy (used by bin/spam-doctor).
     *
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $fields = [];
        foreach ($this->fields as $normalised => $rule) {
            $fields[] = [
                'field' => $rule['configured_as'],
                'normalised' => $normalised,
                'require_cyrillic' => $rule['require_cyrillic'],
                'min_letters' => $rule['min_letters'],
                'missing_score' => $rule['missing_score'],
                'min_cyrillic_ratio' => $rule['min_cyrillic_ratio'],
            ];
        }

        return [
            'enabled' => $this->enabled,
            'mixed_script_score' => $this->mixedScriptScore,
            'max_score' => $this->maxScore,
            'fields_source' => $this->fieldsIsMap ? 'map' : 'list',
            'fields' => $fields,
            'mixed_script' => $this->mixedScript,
            'excluded' => $this->excluded,
        ];
    }

    /**
     * @param  list<string>                                                      $warnings
     * @return array{enabled: bool, fields: list<string>, exclude: list<string>}
     */
    private static function mixedScript(Config $config, array &$warnings): array
    {
        $result = ['enabled' => true, 'fields' => [], 'exclude' => []];

        $raw = $config->get('language.mixed_script');

        if ($raw === null) {
            return $result;
        }

        if (\is_bool($raw)) {
            $result['enabled'] = $raw;

            return $result;
        }

        if (!\is_array($raw)) {
            $warnings[] = \sprintf(
                'language.mixed_script must be a boolean or an array, %s given; using defaults',
                self::describe($raw),
            );

            return $result;
        }

        if (\array_key_exists('enabled', $raw)) {
            if (\is_bool($raw['enabled'])) {
                $result['enabled'] = $raw['enabled'];
            } else {
                $warnings[] = \sprintf(
                    'language.mixed_script.enabled must be a boolean, %s given; using true',
                    self::describe($raw['enabled']),
                );
            }
        }

        $result['fields'] = self::fieldList($raw['fields'] ?? [], 'language.mixed_script.fields', $warnings);
        $result['exclude'] = self::fieldList($raw['exclude'] ?? [], 'language.mixed_script.exclude', $warnings);

        foreach (array_keys($raw) as $key) {
            if (!\in_array($key, ['enabled', 'fields', 'exclude'], true)) {
                $warnings[] = \sprintf('unknown key language.mixed_script.%s', (string) $key);
            }
        }

        return $result;
    }

    /**
     * @param  list<string>                                                                                                                    $warnings
     * @return array{require_cyrillic: bool, min_letters: int, missing_score: int, min_cyrillic_ratio: float|null, configured_as: string}|null
     */
    private static function parseRule(
        string $name,
        mixed $ruleRaw,
        bool $globalRequire,
        int $globalMinLetters,
        int $globalMissingScore,
        array &$warnings,
    ): ?array {
        if (\is_bool($ruleRaw)) {
            return [
                'require_cyrillic' => $ruleRaw,
                'min_letters' => $globalMinLetters,
                'missing_score' => $globalMissingScore,
                'min_cyrillic_ratio' => null,
                'configured_as' => $name,
            ];
        }

        if (!\is_array($ruleRaw)) {
            $warnings[] = \sprintf(
                'language.fields.%s must be an array of rules or a boolean, %s given; field ignored',
                $name,
                self::describe($ruleRaw),
            );

            return null;
        }

        $rule = [
            'require_cyrillic' => $globalRequire,
            'min_letters' => $globalMinLetters,
            'missing_score' => $globalMissingScore,
            'min_cyrillic_ratio' => null,
            'configured_as' => $name,
        ];

        foreach (array_keys($ruleRaw) as $key) {
            if (!\in_array($key, ['require_cyrillic', 'min_letters', 'missing_score', 'min_cyrillic_ratio'], true)) {
                $warnings[] = \sprintf('unknown key language.fields.%s.%s', $name, (string) $key);
            }
        }

        if (\array_key_exists('require_cyrillic', $ruleRaw)) {
            if (!\is_bool($ruleRaw['require_cyrillic'])) {
                $warnings[] = \sprintf(
                    'language.fields.%s.require_cyrillic must be a boolean, %s given; field ignored',
                    $name,
                    self::describe($ruleRaw['require_cyrillic']),
                );

                return null;
            }

            $rule['require_cyrillic'] = $ruleRaw['require_cyrillic'];
        }

        if (\array_key_exists('min_letters', $ruleRaw)) {
            /** @var mixed $value */
            $value = $ruleRaw['min_letters'];
            if (!\is_int($value) || $value < 1) {
                $warnings[] = \sprintf(
                    'language.fields.%s.min_letters must be an integer >= 1, %s given; field ignored',
                    $name,
                    self::describe($value),
                );

                return null;
            }

            $rule['min_letters'] = $value;
        }

        if (\array_key_exists('missing_score', $ruleRaw)) {
            /** @var mixed $value */
            $value = $ruleRaw['missing_score'];
            if (!\is_int($value) || $value < 0 || $value > 100) {
                $warnings[] = \sprintf(
                    'language.fields.%s.missing_score must be an integer between 0 and 100, %s given; field ignored',
                    $name,
                    self::describe($value),
                );

                return null;
            }

            $rule['missing_score'] = $value;
        }

        if (\array_key_exists('min_cyrillic_ratio', $ruleRaw) && $ruleRaw['min_cyrillic_ratio'] !== null) {
            /** @var mixed $value */
            $value = $ruleRaw['min_cyrillic_ratio'];
            if ((\is_int($value) || \is_float($value)) && $value >= 0 && $value <= 1) {
                $rule['min_cyrillic_ratio'] = (float) $value;
            } else {
                $warnings[] = \sprintf(
                    'language.fields.%s.min_cyrillic_ratio must be a number between 0 and 1, %s given; ratio ignored',
                    $name,
                    self::describe($value),
                );
            }
        }

        return $rule;
    }

    /**
     * @param  list<string> $warnings
     * @return list<string> normalised field names
     */
    private static function fieldList(mixed $value, string $key, array &$warnings): array
    {
        if (\is_string($value)) {
            if (trim($value) === '') {
                return [];
            }

            $normalised = FieldFilter::normalise($value);

            return $normalised === '' ? [] : [$normalised];
        }

        if (!\is_array($value)) {
            $warnings[] = \sprintf('%s must be a list of field names, %s given; ignored', $key, self::describe($value));

            return [];
        }

        $names = [];
        foreach ($value as $item) {
            if (!\is_string($item) || trim($item) === '') {
                $warnings[] = \sprintf('%s entries must be non-empty field names, %s ignored', $key, self::describe($item));
                continue;
            }

            $normalised = FieldFilter::normalise($item);
            if ($normalised === '') {
                $warnings[] = \sprintf('%s entries must be non-empty field names, %s ignored', $key, self::describe($item));
                continue;
            }

            $names[] = $normalised;
        }

        return array_values(array_unique($names));
    }

    /**
     * @param list<string> $warnings
     */
    private static function boolValue(Config $config, string $path, bool $default, array &$warnings): bool
    {
        /** @var mixed $raw */
        $raw = $config->get($path, $default);

        if (\is_bool($raw)) {
            return $raw;
        }

        if (\is_int($raw) || \is_string($raw)) {
            $parsed = filter_var($raw, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
            if ($parsed !== null) {
                return $parsed;
            }
        }

        $warnings[] = \sprintf('%s must be a boolean, %s given; using %s', $path, self::describe($raw), $default ? 'true' : 'false');

        return $default;
    }

    private static function describe(mixed $value): string
    {
        return match (true) {
            $value === null => 'null',
            \is_bool($value) => $value ? 'true' : 'false',
            \is_int($value), \is_float($value) => (string) $value,
            \is_string($value) => '"' . (mb_strlen($value) > 40 ? mb_substr($value, 0, 40) . '…' : $value) . '"',
            \is_array($value) => 'array',
            default => get_debug_type($value),
        };
    }
}
