<?php

declare(strict_types=1);

namespace FormSpamChecker\Data;

use FormSpamChecker\Config;
use FormSpamChecker\Support\ClientIp;
use FormSpamChecker\Support\TextNormalizer;
use NoDiscard;

/**
 * Immutable snapshot of one request as the checks see it.
 *
 * Everything here is untrusted input. The object never mutates: `withFields()`
 * and `withFormId()` return new instances and are marked `#[\NoDiscard]` so a
 * forgotten assignment is reported by PHP instead of silently losing the change.
 * @psalm-api
 */
final readonly class RequestData
{
    /** @var array<string, mixed> */
    public readonly array $fields;

    /**
     * @param array<string, mixed>  $fields
     * @param array<string, string> $headers lower-case header names
     * @param array<string, string> $cookies
     * @param array<string, mixed>  $query
     */
    public function __construct(
        array $fields = [],
        public string $ip = '',
        public array $headers = [],
        public array $cookies = [],
        public array $query = [],
        public string $method = 'POST',
        public string $uri = '',
        public string $body = '',
        public ?int $now = null,
        public string $formId = 'default',
        public bool $oversized = false,
    ) {
        $this->fields = self::scrubFieldNames($fields);
    }

    /**
     * @param  array<mixed>         $fields
     * @return array<string, mixed>
     */
    private static function scrubFieldNames(array $fields): array
    {
        $clean = [];

        /** @var mixed $value */
        foreach ($fields as $name => $value) {
            $clean = array_merge($clean, [TextNormalizer::scrubUtf8((string) $name) => $value]);
        }

        return $clean;
    }

    public function hasField(string $name): bool
    {
        return \array_key_exists($name, $this->fields);
    }

    private const int MAX_ARRAY_DEPTH = 4;
    private const int MAX_FIELD_BYTES = 20000;
    private const int MAX_TOTAL_BYTES = 131072;

    /**
     * Field value as a trimmed string. Arrays are flattened recursively so
     * `name[]=спам` cannot slip past the checks; objects/other types become ''.
     */
    public function field(string $name): string
    {
        if (!\array_key_exists($name, $this->fields)) {
            return '';
        }

        return trim($this->flattenValue($this->fields[$name], 0));
    }

    /**
     * True when at least one top-level field (or nested value) is an array.
     */
    public function hasArrayFields(): bool
    {
        /** @var mixed $value */
        foreach ($this->fields as $value) {
            if (self::containsArray($value, 0)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  list<string>          $exclude
     * @return array<string, string>
     */
    public function content(array $exclude = []): array
    {
        $flip = array_fill_keys($exclude, true);
        $result = [];
        $totalBytes = 0;

        /** @var mixed $value */
        foreach ($this->fields as $name => $value) {
            if (isset($flip[$name])) {
                continue;
            }

            if (\is_array($value)) {
                $candidate = trim($this->flattenValue($value, 0));
            } elseif (\is_string($value)) {
                $candidate = trim(TextNormalizer::scrubUtf8($value));
            } elseif (\is_int($value) || \is_float($value)) {
                $candidate = (string) $value;
            } else {
                continue;
            }

            if ($candidate === '') {
                continue;
            }

            $remaining = self::MAX_TOTAL_BYTES - $totalBytes;

            if ($remaining <= 0) {
                break;
            }

            if (\strlen($candidate) > $remaining) {
                $candidate = mb_strcut($candidate, 0, $remaining);
            }

            $totalBytes += \strlen($candidate);
            $result[$name] = $candidate;
        }

        return $result;
    }

    private function flattenValue(mixed $value, int $depth): string
    {
        if ($depth > self::MAX_ARRAY_DEPTH) {
            return '';
        }

        if (\is_string($value)) {
            return TextNormalizer::scrubUtf8($value);
        }

        if (\is_int($value) || \is_float($value)) {
            return (string) $value;
        }

        if (\is_bool($value)) {
            return $value ? '1' : '';
        }

        if (!\is_array($value)) {
            return '';
        }

        $parts = [];

        /** @var mixed $item */
        foreach ($value as $item) {
            $part = trim($this->flattenValue($item, $depth + 1));

            if ($part !== '') {
                $parts[] = $part;
            }
        }

        $joined = implode("\n", $parts);

        return \strlen($joined) > self::MAX_FIELD_BYTES
            ? mb_strcut($joined, 0, self::MAX_FIELD_BYTES)
            : $joined;
    }

    private static function containsArray(mixed $value, int $depth): bool
    {
        if ($depth > self::MAX_ARRAY_DEPTH) {
            return false;
        }

        if (\is_array($value)) {
            /** @var mixed $item */
            foreach ($value as $item) {
                if (self::containsArray($item, $depth + 1)) {
                    return true;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * @param list<string> $exclude
     */
    public function text(array $exclude = []): string
    {
        return implode("\n", $this->content($exclude));
    }

    /**
     * Case-insensitive header lookup.
     */
    public function header(string $name): string
    {
        $key = strtolower($name);

        foreach ($this->headers as $headerName => $headerValue) {
            if (strtolower($headerName) === $key) {
                return $headerValue;
            }
        }

        return '';
    }

    public function userAgent(): string
    {
        return $this->header('user-agent');
    }

    /**
     * First non-empty value among the given field names.
     *
     * @param list<string> $fields
     */
    public function first(array $fields): string
    {
        foreach ($fields as $field) {
            $value = $this->field($field);
            if ($value !== '') {
                return $value;
            }
        }

        return '';
    }

    /**
     * Truncated, single-line field samples for privacy-aware logs.
     *
     * @param  list<string>          $exclude
     * @return array<string, string>
     */
    public function sample(array $exclude = [], int $limit = 120): array
    {
        $sample = [];
        foreach ($this->content($exclude) as $name => $value) {
            $single = preg_replace('/(*UCP)\s+/u', ' ', $value) ?? $value;
            $sample[$name] = mb_substr($single, 0, $limit);
        }

        return $sample;
    }

    public function referer(): string
    {
        return $this->header('referer');
    }

    public function timestamp(): int
    {
        return $this->now ?? time();
    }

    /**
     * @param array<string, mixed> $fields
     */
    #[NoDiscard]
    public function withFields(array $fields): self
    {
        return new self(
            $fields,
            $this->ip,
            $this->headers,
            $this->cookies,
            $this->query,
            $this->method,
            $this->uri,
            $this->body,
            $this->now,
            $this->formId,
            $this->oversized,
        );
    }

    #[NoDiscard]
    public function withFormId(string $formId): self
    {
        return new self(
            $this->fields,
            $this->ip,
            $this->headers,
            $this->cookies,
            $this->query,
            $this->method,
            $this->uri,
            $this->body,
            $this->now,
            $formId,
            $this->oversized,
        );
    }

    /**
     * Build the request snapshot from PHP superglobals (or from explicit arrays).
     *
     * @param array<string, mixed>|null $server
     * @param array<string, mixed>|null $post
     */
    public static function fromGlobals(?array $server = null, ?array $post = null, string $formId = 'default', ?Config $config = null): self
    {
        if ($server === null) {
            /** @var array<string, mixed> $server */
            $server = $_SERVER;
        }

        if ($post === null) {
            /** @var array<string, mixed> $post */
            $post = $_POST;
        }

        $headers = [];
        foreach ($server as $key => $value) {
            if (!\is_string($value)) {
                continue;
            }

            if (str_starts_with($key, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($key, 5)))] = $value;
            } elseif (\in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                $headers[strtolower(str_replace('_', '-', $key))] = $value;
            }
        }

        $ip = ClientIp::resolve($server, $config);

        $query = [];
        if (isset($server['QUERY_STRING']) && \is_string($server['QUERY_STRING']) && $server['QUERY_STRING'] !== '') {
            $parsedQuery = [];
            parse_str($server['QUERY_STRING'], $parsedQuery);
            foreach (array_keys($parsedQuery) as $queryKey) {
                if (\is_string($queryKey)) {
                    $query = array_replace($query, [$queryKey => $parsedQuery[$queryKey]]);
                }
            }
        }

        $cookies = [];
        /** @var array<array-key, mixed> $rawCookies */
        $rawCookies = $_COOKIE;
        /** @var mixed $cookieValue */
        foreach ($rawCookies as $cookieName => $cookieValue) {
            if (\is_string($cookieName) && \is_string($cookieValue)) {
                $cookies[$cookieName] = $cookieValue;
            }
        }

        /** @var mixed $method */
        $method = $server['REQUEST_METHOD'] ?? 'POST';
        if (!\is_string($method) || $method === '') {
            $method = 'POST';
        }

        /** @var mixed $uri */
        $uri = $server['REQUEST_URI'] ?? '';
        if (!\is_string($uri)) {
            $uri = '';
        }

        /** @var mixed $contentLength */
        $contentLength = $server['CONTENT_LENGTH'] ?? null;
        $length = \is_int($contentLength)
            ? $contentLength
            : (\is_string($contentLength) && is_numeric($contentLength) ? (int) $contentLength : 0);

        return new self(
            fields: $post,
            ip: $ip,
            headers: $headers,
            cookies: $cookies,
            query: $query,
            method: strtoupper($method),
            uri: $uri,
            body: '',
            formId: $formId,
            oversized: $length > 8 * 1024 * 1024,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'fields' => $this->fields,
            'ip' => $this->ip,
            'headers' => $this->headers,
            'cookies' => $this->cookies,
            'query' => $this->query,
            'method' => $this->method,
            'uri' => $this->uri,
            'now' => $this->timestamp(),
            'formId' => $this->formId,
        ];
    }
}
