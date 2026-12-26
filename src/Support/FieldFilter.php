<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

use FormSpamChecker\Config;
use FormSpamChecker\Data\RequestData;

/**
 * Field selection shared by the text checks (keywords, links, length,
 * repetition) and used for field-name normalisation by the language rules.
 *
 * Configuration for a check named `<check>`:
 *
 *     'links' => [
 *         'fields' => ['message', 'comment'],   // list = include only these
 *         // or: 'fields' => ['include' => [...], 'exclude' => [...]],
 *         'exclude' => ['page_url'],            // dropped from this check
 *     ],
 *
 * Precedence: a field is inspected when it is non-empty, not listed in the
 * global `fields.exclude`, not listed in `<check>.exclude` (or the `exclude`
 * part of a `fields` map), and — when an include list is given — listed in it.
 * Field names are compared ignoring case and separators, so `first_name`,
 * `firstName` and `FirstName` are the same field.
 *
 * Security checks (XSS, SQL injection) deliberately do not use this filter:
 * they must inspect every field the application receives.
 */
final readonly class FieldFilter
{
    /**
     * @param list<string> $include normalised names; empty means "all fields"
     * @param list<string> $exclude normalised names
     */
    private function __construct(
        private array $include,
        private array $exclude,
    ) {}

    /**
     * Resolve the filter for one check from configuration.
     *
     * `$legacyIncludeKey` is an older include-only key (for example
     * `keywords.scan_fields`); it is used only when the new `fields` key does
     * not yield an include list, so old configurations keep working.
     */
    public static function forCheck(Config $config, string $check, string $legacyIncludeKey = ''): self
    {
        $include = [];
        $exclude = [];

        /** @var mixed $fields */
        $fields = $config->get($check . '.fields');
        if (\is_string($fields) && trim($fields) !== '') {
            $include[] = self::normalise($fields);
        } elseif (\is_array($fields)) {
            if (array_is_list($fields)) {
                $include = self::names($fields);
            } else {
                $include = self::names($fields['include'] ?? []);
                $exclude = self::names($fields['exclude'] ?? []);
            }
        }

        if ($include === [] && $legacyIncludeKey !== '') {
            $include = self::names($config->get($legacyIncludeKey, []));
        }

        $exclude = [...$exclude, ...self::names($config->get($check . '.exclude', []))];

        return new self(
            include: array_values(array_unique($include)),
            exclude: array_values(array_unique($exclude)),
        );
    }

    /**
     * Selected fields as name => trimmed non-empty value.
     *
     * @return array<string, string>
     */
    public function select(RequestData $data, Config $config): array
    {
        $globalExclude = [];
        foreach ($config->excludedFields() as $name) {
            $globalExclude[self::normalise($name)] = true;
        }

        $include = array_fill_keys($this->include, true);
        $exclude = array_fill_keys($this->exclude, true);

        $selected = [];
        foreach ($data->content() as $name => $value) {
            $normalised = self::normalise($name);

            if (isset($globalExclude[$normalised]) || isset($exclude[$normalised])) {
                continue;
            }

            if ($include !== [] && !isset($include[$normalised])) {
                continue;
            }

            $selected[$name] = $value;
        }

        return $selected;
    }

    /**
     * Field name without case or separators: `first_name` -> `firstname`.
     */
    public static function normalise(string $field): string
    {
        $field = TextNormalizer::scrubUtf8($field);

        return strtolower((string) preg_replace('/[^\p{L}\p{N}]+/u', '', $field));
    }

    /**
     * Configured selector in machine-readable form (used by bin/spam-doctor).
     *
     * @return array{include: list<string>, exclude: list<string>}
     */
    public function toArray(): array
    {
        return ['include' => $this->include, 'exclude' => $this->exclude];
    }

    /**
     * @param  mixed        $value a list of field names, or one name
     * @return list<string>
     */
    private static function names(mixed $value): array
    {
        if (\is_string($value)) {
            return trim($value) === '' ? [] : [self::normalise($value)];
        }

        if (!\is_array($value)) {
            return [];
        }

        $names = [];
        /** @var mixed $item */
        foreach ($value as $item) {
            if (\is_string($item) && trim($item) !== '') {
                $names[] = self::normalise($item);
            }
        }

        return $names;
    }
}
