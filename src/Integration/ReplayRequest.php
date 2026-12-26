<?php

declare(strict_types=1);

namespace FormSpamChecker\Integration;

use Closure;
use InvalidArgumentException;

/**
 * Replayable reconstruction of one {@see RejectedStore} record.
 *
 * A rejected submission is only useful if it can become a real one. This class
 * rebuilds the original request from the stored record — method, URL (scheme +
 * host + URI from the record), content type and body, plus the headers a form
 * handler actually looks at — and can perform it through a PHP stream context.
 *
 * Safety rules, all deliberate:
 *  - the target defaults to the record's own URL; a different host needs an
 *    explicit `--allow-host-change` because replaying personal data to the
 *    wrong server is a data leak;
 *  - Cookie/Authorization are never replayed, even if an operator stored them;
 *  - a replay without `confirm: true` only returns the plan — sending must be
 *    requested explicitly (the CLI requires `--confirm`);
 *  - uploads are replayed as `multipart/form-data` only when their bytes were
 *    stored (`rejected.store_files`); otherwise the replay refuses instead of
 *    silently sending a submission without its attachments.
 * @psalm-api
 */
final readonly class ReplayRequest
{
    /**
     * Headers copied from the record when they exist.
     *
     * @var list<string>
     */
    private const array REPLAY_HEADERS = [
        'user-agent',
        'referer',
        'origin',
        'accept',
        'accept-language',
        'x-requested-with',
    ];

    /**
     * @param array<string, string>                                                           $headers
     * @param list<array{field: string, name: string, type: string, size: int, path: string}> $files
     * @param list<string>                                                                    $warnings
     */
    public function __construct(
        public string $method,
        public string $url,
        public array $headers,
        public string $body,
        public string $contentType = '',
        public array $files = [],
        public array $warnings = [],
    ) {}

    /**
     * Build the replay from a stored record.
     *
     * @param  array<string, mixed>     $record        a record as stored by RejectedStore
     * @param  string|null              $url           explicit target; null = the record's URL
     * @param  string|null              $baseDirectory registry site directory (needed for stored uploads)
     * @throws InvalidArgumentException when the record cannot be replayed safely
     */
    public static function fromRecord(array $record, ?string $url = null, ?string $baseDirectory = null): self
    {
        $target = $url !== null && $url !== '' ? $url : self::originalUrl($record);

        if ($target === '') {
            throw new InvalidArgumentException('The record has no request URL; pass --url=');
        }

        $scheme = strtolower((string) parse_url($target, PHP_URL_SCHEME));

        if (!\in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidArgumentException('Replay URL must use http or https: ' . $target);
        }

        /** @var mixed $rawRequest */
        $rawRequest = $record['request'] ?? null;
        /** @var mixed $rawPayload */
        $rawPayload = $record['payload'] ?? null;
        $request = \is_array($rawRequest) ? self::stringKeyed($rawRequest) : [];
        $payload = \is_array($rawPayload) ? self::stringKeyed($rawPayload) : [];
        /** @var mixed $methodValue */
        $methodValue = $request['method'] ?? null;
        $method = strtoupper(\is_string($methodValue) ? $methodValue : 'POST');

        if (!\in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
            throw new InvalidArgumentException('Only POST, PUT and PATCH requests can be replayed, "'
                . $method . '" was recorded.');
        }

        /** @var mixed $payloadFields */
        $payloadFields = $payload['fields'] ?? null;
        $fields = \is_array($payloadFields) ? self::stringKeyed($payloadFields) : [];
        /** @var mixed $rawFiles */
        $rawFiles = $payload['files'] ?? null;
        $fileMetadata = \is_array($rawFiles) ? $rawFiles : [];

        $headers = self::replayHeaders($record);
        $storedFiles = self::storedFiles($payload, $baseDirectory);
        $warnings = [];

        if (($record['truncated'] ?? false) === true) {
            $warnings[] = 'The stored record is truncated: the replay may not match the original submission exactly.';
        }

        if (($payload['stored'] ?? true) !== true) {
            throw new InvalidArgumentException(
                'The payload was not stored for this record (rejected.store_payload=false); nothing to replay.',
            );
        }

        $expectedUploads = 0;
        /** @var mixed $meta */
        foreach ($fileMetadata as $meta) {
            if (\is_array($meta) && (!\array_key_exists('error', $meta) || $meta['error'] === UPLOAD_ERR_OK)) {
                $expectedUploads++;
            }
        }

        if ($fileMetadata !== [] && ($expectedUploads === 0 || \count($storedFiles) < $expectedUploads)) {
            throw new InvalidArgumentException(
                'The submission had uploaded files but their bytes were not stored '
                . '(rejected.store_files=false or a copy failed); replaying without them would send an incomplete submission.',
            );
        }

        if ($storedFiles !== []) {
            $boundary = '----FormSpamCheckerReplay' . bin2hex(random_bytes(12));
            $body = self::multipartBody($fields, $storedFiles, $boundary);
            $contentType = 'multipart/form-data; boundary=' . $boundary;

            return new self(
                method: $method,
                url: $target,
                headers: $headers + [
                    'Content-Type' => $contentType,
                    'Content-Length' => (string) \strlen($body),
                    'Connection' => 'close',
                ],
                body: $body,
                contentType: $contentType,
                files: $storedFiles,
                warnings: $warnings,
            );
        }

        $body = http_build_query(
            $fields,
            '',
            '&',
            PHP_QUERY_RFC1738,
        );

        $contentType = 'application/x-www-form-urlencoded';

        return new self(
            method: $method,
            url: $target,
            headers: $headers + [
                'Content-Type' => $contentType,
                'Content-Length' => (string) \strlen($body),
                'Connection' => 'close',
            ],
            body: $body,
            contentType: $contentType,
            files: [],
            warnings: $warnings,
        );
    }

    /**
     * URL of the original request as recorded.
     *
     * @param array<string, mixed> $record
     */
    public static function originalUrl(array $record): string
    {
        /** @var mixed $rawRequest */
        $rawRequest = $record['request'] ?? null;
        $request = \is_array($rawRequest) ? $rawRequest : [];

        /** @var mixed $url */
        $url = $request['url'] ?? '';
        if (\is_string($url) && $url !== '') {
            return $url;
        }

        /** @var mixed $hostValue */
        $hostValue = $request['host'] ?? null;
        /** @var mixed $uriValue */
        $uriValue = $request['uri'] ?? null;
        /** @var mixed $schemeValue */
        $schemeValue = $request['scheme'] ?? null;

        $host = \is_string($hostValue) ? $hostValue : '';
        $uri = \is_string($uriValue) ? $uriValue : '';
        $scheme = \is_string($schemeValue) && $schemeValue !== '' ? $schemeValue : 'https';

        if ($host === '') {
            return $uri;
        }

        return $scheme . '://' . $host . $uri;
    }

    /**
     * Lower-cased host of an absolute URL; '' when it cannot be parsed.
     */
    public static function hostOf(string $url): string
    {
        $host = parse_url($url, PHP_URL_HOST);

        if (!\is_string($host) || $host === '') {
            return '';
        }

        return strtolower(rtrim($host, '.'));
    }

    /**
     * Validate the replay target against the record.
     *
     * @param  array<string, mixed> $record
     * @return string|null          a human-readable reason to refuse, or null when allowed
     */
    public static function checkTarget(array $record, ?string $url, bool $allowHostChange): ?string
    {
        /** @var mixed $rawRequest */
        $rawRequest = $record['request'] ?? null;
        $request = \is_array($rawRequest) ? $rawRequest : [];
        /** @var mixed $canonicalValue */
        $canonicalValue = $request['canonical_host'] ?? null;
        $canonical = \is_string($canonicalValue)
            ? strtolower(rtrim(trim($canonicalValue), '.'))
            : '';
        $originalUrl = self::originalUrl($record);
        $originalHost = $canonical !== '' ? $canonical : self::hostOf($originalUrl);
        $target = $url !== null && $url !== '' ? $url : $originalUrl;

        if ($target === '') {
            return 'The record has no request URL; pass --url=';
        }

        $targetHost = self::hostOf($target);

        if ($targetHost === '') {
            return 'Replay URL has no host: ' . $target;
        }

        $targetScheme = strtolower((string) parse_url($target, PHP_URL_SCHEME));

        if (!\in_array($targetScheme, ['http', 'https'], true)) {
            return 'Replay URL must use http or https: ' . $target;
        }

        if ($originalHost !== '' && $targetHost !== $originalHost && !$allowHostChange) {
            return \sprintf(
                'Refusing to replay to a different host: target "%s", record "%s". '
                . 'Pass --allow-host-change to override.',
                $targetHost,
                $originalHost,
            );
        }

        if (!$allowHostChange && $originalUrl !== '' && $url !== null && $url !== '') {
            $originalScheme = strtolower((string) parse_url($originalUrl, PHP_URL_SCHEME));

            if ($originalScheme !== '' && $targetScheme !== $originalScheme) {
                return \sprintf(
                    'Refusing to replay over a different scheme: target "%s", record "%s". '
                    . 'Pass --allow-host-change to override.',
                    $targetScheme,
                    $originalScheme,
                );
            }

            $originalPort = self::effectivePort($originalUrl, $originalScheme);
            $targetPort = self::effectivePort($target, $targetScheme);

            if ($originalPort !== 0 && $targetPort !== 0 && $originalPort !== $targetPort) {
                return \sprintf(
                    'Refusing to replay to a different port: target %d, record %d. '
                    . 'Pass --allow-host-change to override.',
                    $targetPort,
                    $originalPort,
                );
            }
        }

        return null;
    }

    private static function effectivePort(string $url, string $scheme): int
    {
        $port = parse_url($url, PHP_URL_PORT);

        if (\is_int($port)) {
            return $port;
        }

        return match ($scheme) {
            'http' => 80,
            'https' => 443,
            default => 0,
        };
    }

    /**
     * What would be sent; safe to print.
     *
     * @return array<string, mixed>
     */
    public function preview(): array
    {
        return [
            'sent' => false,
            'confirmed' => false,
            'method' => $this->method,
            'url' => $this->url,
            'content_type' => $this->contentType,
            'headers' => $this->headers,
            'body_bytes' => \strlen($this->body),
            'body_preview' => mb_strcut($this->body, 0, 1200),
            'files' => array_map(
                static fn(array $file): array => ['name' => $file['name'], 'size' => $file['size'], 'type' => $file['type']],
                $this->files,
            ),
            'warnings' => $this->warnings,
        ];
    }

    /**
     * Dry-run by default: only an explicit `confirm: true` sends anything.
     *
     * @return array<string, mixed>
     */
    public function replay(bool $confirm = false): array
    {
        if (!$confirm) {
            return $this->preview();
        }

        return $this->send();
    }

    /**
     * Perform the request with a stream context and report the HTTP result.
     *
     * The transport is injectable so a caller (and the test suite) can exercise
     * the response parsing without a network round-trip; production passes null
     * and the request goes through `file_get_contents()`.
     *
     * @param  (Closure(): array{0: string|false, 1: list<string>})|null             $transport
     * @return array{sent: bool, ok: bool, status: int, body: string, error: string}
     */
    public function send(float $timeout = 10.0, ?Closure $transport = null): array
    {
        $lines = [];

        foreach ($this->headers as $name => $value) {
            $lines[] = self::sanitizeHeader($name) . ': ' . self::sanitizeHeader($value);
        }

        $context = stream_context_create([
            'http' => [
                'method' => $this->method,
                'header' => implode("\r\n", $lines),
                'content' => $this->body,
                'timeout' => $timeout,
                'ignore_errors' => true,
                'follow_location' => 0,
                'max_redirects' => 1,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        if ($transport !== null) {
            [$body, $responseHeaders] = $transport();
        } else {
            $body = @file_get_contents($this->url, false, $context, 0, 2001);
            // PHP 8.5 deprecates the magic $http_response_header variable.
            $responseHeaders = http_get_last_response_headers() ?? [];
        }

        $status = 0;

        /** @var string $header */
        foreach ($responseHeaders as $header) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $header, $matches) === 1) {
                $status = (int) $matches[1];
                break;
            }
        }

        $error = '';

        if ($body === false && $status === 0) {
            $lastError = error_get_last();
            $error = $lastError !== null ? $lastError['message'] : 'transport error';
        }

        return [
            'sent' => true,
            'ok' => $status >= 200 && $status < 400,
            'status' => $status,
            'body' => mb_strcut($body === false ? '' : $body, 0, 2000),
            'error' => $error,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'method' => $this->method,
            'url' => $this->url,
            'content_type' => $this->contentType,
            'headers' => $this->headers,
            'body_bytes' => \strlen($this->body),
            'body_preview' => mb_strcut($this->body, 0, 1200),
            'files' => $this->files,
            'warnings' => $this->warnings,
        ];
    }

    /**
     * @param  array<string, mixed>  $record
     * @return array<string, string>
     */
    private static function replayHeaders(array $record): array
    {
        /** @var mixed $rawRequest */
        $rawRequest = $record['request'] ?? null;
        $request = \is_array($rawRequest) ? $rawRequest : [];
        /** @var mixed $rawHeaders */
        $rawHeaders = $request['headers'] ?? null;
        $stored = \is_array($rawHeaders) ? $rawHeaders : [];
        $headers = [];

        foreach ($stored as $name => $value) {
            if (!\is_string($name) || !\is_string($value) || $value === '') {
                continue;
            }

            $lower = strtolower($name);

            // Secrets are never replayed, whatever was stored for inspection.
            if (\in_array($lower, ['cookie', 'authorization', 'proxy-authorization', 'x-api-key', 'host', 'content-type', 'content-length'], true)) {
                continue;
            }

            if (!\in_array($lower, self::REPLAY_HEADERS, true)) {
                continue;
            }

            $clean = self::sanitizeHeader($value);

            if ($clean !== '') {
                $headers[ucwords($lower, '-')] = $clean;
            }
        }

        return $headers;
    }

    /**
     * @param  array<string, mixed>                                                            $payload
     * @throws InvalidArgumentException                                                        when a stored upload escapes the registry tree or is missing
     * @return list<array{field: string, name: string, type: string, size: int, path: string}>
     */
    private static function storedFiles(array $payload, ?string $baseDirectory): array
    {
        /** @var mixed $rawFiles */
        $rawFiles = $payload['files'] ?? null;
        $files = \is_array($rawFiles) ? $rawFiles : [];
        $stored = [];

        /** @var mixed $file */
        foreach ($files as $file) {
            if (!\is_array($file) || ($file['stored'] ?? false) !== true) {
                continue;
            }

            if ($baseDirectory === null || $baseDirectory === '') {
                throw new InvalidArgumentException(
                    'The record has stored uploads; replay needs the registry directory (pass --site/--path).',
                );
            }

            /** @var mixed $relativeValue */
            $relativeValue = $file['stored_path'] ?? null;
            $relative = \is_string($relativeValue) ? $relativeValue : '';

            /** @var mixed $nameValue */
            $nameValue = $file['name'] ?? null;
            $name = \is_string($nameValue) ? $nameValue : 'upload.bin';

            if ($relative === '') {
                throw new InvalidArgumentException('Stored upload has no path: ' . (\is_string($nameValue) ? $nameValue : 'unknown'));
            }

            $path = self::resolveStoredPath($baseDirectory, $relative);

            if ($path === null) {
                throw new InvalidArgumentException('Stored upload is missing or outside the registry tree: ' . $relative);
            }

            /** @var mixed $fieldValue */
            $fieldValue = $file['field'] ?? null;
            /** @var mixed $typeValue */
            $typeValue = $file['type'] ?? null;
            /** @var mixed $sizeValue */
            $sizeValue = $file['size'] ?? null;

            $field = \is_string($fieldValue) && $fieldValue !== '' ? $fieldValue : 'file';

            $stored[] = [
                'field' => $field,
                'name' => $name,
                'type' => \is_string($typeValue) && $typeValue !== ''
                    ? $typeValue
                    : 'application/octet-stream',
                'size' => \is_int($sizeValue) ? $sizeValue : 0,
                'path' => $path,
            ];
        }

        return $stored;
    }

    private static function resolveStoredPath(string $baseDirectory, string $relative): ?string
    {
        if (str_contains($relative, '..')) {
            return null;
        }

        $base = realpath($baseDirectory);
        $path = realpath($baseDirectory . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative));

        if ($base === false || $path === false) {
            return null;
        }

        $prefix = rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

        return str_starts_with($path, $prefix) ? $path : null;
    }

    /**
     * @param array<string, mixed>                                                            $fields
     * @param list<array{field: string, name: string, type: string, size: int, path: string}> $files
     */
    private static function multipartBody(array $fields, array $files, string $boundary): string
    {
        $body = '';

        foreach (self::flattenFields($fields) as [$name, $value]) {
            $body .= '--' . $boundary . "\r\n"
                . 'Content-Disposition: form-data; name="' . self::quote($name) . '"' . "\r\n\r\n"
                . $value . "\r\n";
        }

        foreach ($files as $file) {
            $contents = @file_get_contents($file['path']);

            if ($contents === false) {
                throw new InvalidArgumentException('Cannot read stored upload: ' . $file['path']);
            }

            $type = self::sanitizeHeader($file['type']);
            if ($type === '' || preg_match('~^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$~', $type) !== 1) {
                $type = 'application/octet-stream';
            }

            $body .= '--' . $boundary . "\r\n"
                . 'Content-Disposition: form-data; name="' . self::quote($file['field']) . '"; filename="' . self::quote($file['name']) . '"' . "\r\n"
                . 'Content-Type: ' . $type . "\r\n\r\n"
                . $contents . "\r\n";
        }

        return $body . '--' . $boundary . "--\r\n";
    }

    /**
     * @param  array<string, mixed>              $fields
     * @return list<array{0: string, 1: string}>
     */
    private static function flattenFields(array $fields, string $prefix = ''): array
    {
        $result = [];

        /** @var mixed $value */
        foreach ($fields as $name => $value) {
            $path = $prefix === '' ? $name : $prefix . '[' . $name . ']';

            if (\is_array($value)) {
                $result = [...$result, ...self::flattenFields(self::stringKeyed($value), $path)];
                continue;
            }

            if (\is_scalar($value) && $value !== false) {
                $result[] = [$path, \is_string($value) ? $value : (string) $value];
            }
        }

        return $result;
    }

    /**
     * @param  array<mixed>         $values
     * @return array<string, mixed>
     */
    private static function stringKeyed(array $values): array
    {
        $typed = [];

        /** @var mixed $value */
        foreach ($values as $key => $value) {
            if (\is_string($key)) {
                $typed = array_replace($typed, [$key => $value]);
            }
        }

        return $typed;
    }

    private static function quote(string $value): string
    {
        return str_replace(['"', "\r", "\n", "\0"], ['%22', '', '', ''], $value);
    }

    private static function sanitizeHeader(string $value): string
    {
        return trim(str_replace(["\r", "\n", "\0"], '', $value));
    }
}
