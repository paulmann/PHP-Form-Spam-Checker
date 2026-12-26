<?php

declare(strict_types=1);

namespace FormSpamChecker\Waf;

use FormSpamChecker\Config;
use FormSpamChecker\Support\TextNormalizer;
use InvalidArgumentException;
use Override;

/**
 * Shared behaviour of the built-in rules: the enable switch, configurable
 * severity/hardness, pattern lists and the text sources a content rule scans.
 *
 * The configuration key of a rule is `waf.rules.<name>`. It accepts either a
 * plain boolean (`true`/`false`) or an array with the keys `enabled`,
 * `severity`, `hard`, `patterns`, `extra_patterns`, `allowlist` — so a site can
 * tune one rule without a new class.
 */
abstract class AbstractRule implements RuleInterface
{
    /** @var int */
    protected const int DEFAULT_SEVERITY = 80;

    protected const bool DEFAULT_HARD = true;

    public function __construct(
        protected readonly Config $config,
    ) {}

    /**
     * Inspect the request unless the rule is disabled.
     */
    #[Override]
    final public function inspect(WafRequest $request): ?WafFinding
    {
        if (!$this->enabled()) {
            return null;
        }

        return $this->check($request);
    }

    /**
     * Rule-specific inspection; called only when the rule is enabled.
     */
    abstract protected function check(WafRequest $request): ?WafFinding;

    /**
     * Default of `waf.rules.<name>` when the configuration does not set it.
     */
    abstract protected function defaultEnabled(): bool;

    /**
     * Is this rule enabled for the current configuration?
     */
    final public function enabled(): bool
    {
        /** @var mixed $raw */
        $raw = $this->config->get('waf.rules.' . $this->name());

        if (\is_array($raw)) {
            if (!\array_key_exists('enabled', $raw)) {
                return $this->defaultEnabled();
            }

            $flag = filter_var($raw['enabled'], FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);

            return $flag ?? $this->defaultEnabled();
        }

        return $this->config->bool('waf.rules.' . $this->name(), $this->defaultEnabled());
    }

    /**
     * Effective severity (0..100): rule default with an optional config override.
     */
    final protected function severity(): int
    {
        /** @var mixed $value */
        $value = $this->option('severity', static::DEFAULT_SEVERITY);

        if (\is_int($value) || \is_float($value) || (\is_string($value) && is_numeric($value))) {
            return max(0, min(100, (int) $value));
        }

        return static::DEFAULT_SEVERITY;
    }

    /**
     * Effective hardness: a hard finding blocks the request on its own.
     */
    final protected function hard(): bool
    {
        /** @var mixed $value */
        $value = $this->option('hard', static::DEFAULT_HARD);

        if (\is_bool($value)) {
            return $value;
        }

        if (\is_scalar($value)) {
            $parsed = filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
            if (\is_bool($parsed)) {
                return $parsed;
            }
        }

        return \boolval(static::DEFAULT_HARD);
    }

    /**
     * Build a finding from the rule's identity and configured defaults.
     *
     * @param  array<string, mixed>     $evidence
     * @throws InvalidArgumentException
     */
    final protected function finding(
        string $reason,
        string $location,
        array $evidence = [],
        ?int $severity = null,
        ?bool $hard = null,
        ?bool $escalate = null,
        ?string $code = null,
    ): WafFinding {
        return new WafFinding(
            rule: $this->name(),
            severity: $severity ?? $this->severity(),
            hard: $hard ?? $this->hard(),
            reason: $reason,
            evidence: $evidence,
            location: $location,
            escalate: $escalate ?? true,
            code: $code,
        );
    }

    /**
     * Read one key of the rule's configuration array; $default when absent.
     */
    final protected function option(string $key, mixed $default): mixed
    {
        /** @var mixed $raw */
        $raw = $this->config->get('waf.rules.' . $this->name());

        if (\is_array($raw) && \array_key_exists($key, $raw)) {
            return $raw[$key];
        }

        return $default;
    }

    /**
     * @param  list<string> $default
     * @return list<string>
     */
    final protected function patternList(string $key, array $default): array
    {
        /** @var mixed $configured */
        $configured = $this->option($key, null);
        $patterns = \is_array($configured) ? self::strings($configured) : $default;

        /** @var mixed $extra */
        $extra = $this->option('extra_' . $key, null);
        if (\is_array($extra)) {
            $patterns = [...$patterns, ...self::strings($extra)];
        }

        return $patterns;
    }

    /**
     * A list-of-strings setting: array when configured, $default otherwise.
     *
     * @param  list<string> $default
     * @return list<string>
     */
    final protected function listOption(string $key, array $default): array
    {
        /** @var mixed $configured */
        $configured = $this->option($key, null);

        return \is_array($configured) ? self::strings($configured) : $default;
    }

    /**
     * True when the configured allowlist matches the text, so it is not scanned.
     */
    final protected function isAllowlisted(string $text): bool
    {
        foreach (['allowlist', 'allow_patterns'] as $key) {
            /** @var mixed $patterns */
            $patterns = $this->option($key, null);

            if (!\is_array($patterns)) {
                continue;
            }

            foreach (self::strings($patterns) as $pattern) {
                if ($pattern !== '' && @preg_match($pattern, $text) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Text sources a content rule scans, keyed by location.
     *
     * The body is included only when it is textual: a multipart upload or a
     * binary payload is not prose and must not be pattern-matched. Header
     * values are scanned by dedicated rules, not here, to avoid treating a
     * legitimate Accept-Language list as an attack.
     *
     * @return array<string, string>
     */
    final protected function requestValues(WafRequest $request, bool $includeUri = true): array
    {
        $values = [];

        if ($includeUri) {
            $values['uri'] = $request->uri;
        }

        /** @var mixed $value */
        foreach ($request->query as $name => $value) {
            $this->flattenInto($values, 'query.' . $name, $value);
        }

        /** @var mixed $value */
        foreach ($request->fields as $name => $value) {
            $this->flattenInto($values, 'field.' . $name, $value);
        }

        foreach ($request->cookies as $name => $value) {
            $this->flattenInto($values, 'cookie.' . $name, $value);
        }

        $body = $request->scannableBody();
        if ($body !== '') {
            $values['body'] = $body;
        }

        return $values;
    }

    /**
     * The text plus its URL-decoded variants.
     *
     * A path traversal payload is usually sent encoded (`..%2f`, double
     * encoded `%252e%252e%252f`), so signatures have to see the decoded form.
     *
     * @return list<string>
     */
    final protected function decodedVariants(string $text): array
    {
        return TextNormalizer::decodeVariants($text);
    }

    /**
     * First pattern that matches one of the text's decoded variants.
     *
     * @param  list<string>                               $patterns
     * @return array{pattern: string, match: string}|null
     */
    final protected function firstMatch(array $patterns, string $text): ?array
    {
        if ($text === '') {
            return null;
        }

        foreach ($this->decodedVariants($text) as $variant) {
            $variant = TextNormalizer::normalise($variant);
            if ($variant === '') {
                continue;
            }

            foreach ($patterns as $pattern) {
                if ($pattern === '') {
                    continue;
                }

                $result = @preg_match($pattern, $variant, $matches);

                if ($result === false) {
                    if (TextNormalizer::pregFailed()) {
                        return [
                            'pattern' => $pattern,
                            'match' => 'regex evaluation failed',
                        ];
                    }

                    continue;
                }

                if ($result !== 1) {
                    continue;
                }

                return [
                    'pattern' => $pattern,
                    'match' => mb_substr($matches[0] ?? '', 0, 120),
                ];
            }
        }

        return null;
    }

    /**
     * @param array<string, string> $target
     */
    private function flattenInto(array &$target, string $prefix, mixed $value, int $depth = 0): void
    {
        if ($depth > 64) {
            return;
        }

        if (\is_array($value)) {
            /** @var mixed $item */
            foreach ($value as $key => $item) {
                $this->flattenInto($target, $prefix . '[' . (string) $key . ']', $item, $depth + 1);
            }

            return;
        }

        if (\is_string($value)) {
            if (trim($value) !== '') {
                $target[$prefix] = $value;
            }

            return;
        }

        if (\is_int($value) || \is_float($value)) {
            $target[$prefix] = (string) $value;
        }
    }

    /**
     * @param  array<mixed> $values
     * @return list<string>
     */
    private static function strings(array $values): array
    {
        $result = [];

        /** @var mixed $value */
        foreach ($values as $value) {
            if (\is_string($value) && $value !== '') {
                $result[] = $value;
            }
        }

        return $result;
    }
}
