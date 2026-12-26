<?php

declare(strict_types=1);

namespace FormSpamChecker\Http;

use FormSpamChecker\Config;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\SpamChecker;
use FormSpamChecker\Storage\StorageInterface;
use FormSpamChecker\Support\ClientIp;
use FormSpamChecker\Support\SecretStrength;
use InvalidArgumentException;
use JsonException;
use Throwable;

/**
 * JSON HTTP endpoint for applications whose back end is not PHP.
 *
 * Deployment: point the web server at this class through a thin entry script
 * (see public/check.php), then POST {"form":..., "fields":{...},
 * "context":{...}}. The endpoint never echoes submitted user data back: the
 * response contains the verdict and the evidence produced by the checks.
 *
 * Security model (2.6.0):
 *  - `endpoint.key` is **required by default** (`endpoint.require_key = true`):
 *    an endpoint without a key answers 503 instead of accepting requests; the
 *    key is sent in `X-Spam-Checker-Key` and compared in constant time.
 *  - Per-IP rate limit (`endpoint.rate_limit`, 30 requests per 60 s) runs before
 *    authentication and answers 429 with `Retry-After`.
 *  - Body and field-count limits are enforced before decoding/processing
 *    (`endpoint.max_body_bytes` 64 KiB, `endpoint.max_fields` 100).
 *  - Internal error details stay in the server log; the client gets a generic
 *    error envelope.
 *  - The client IP for the rate limit is REMOTE_ADDR unless a trusted proxy is
 *    listed in `ip.trusted_proxies`.
 * @psalm-api
 */
final class CheckEndpoint
{
    private const int MIN_BODY_BYTES = 1024;

    /**
     * Messages already written to error_log in this process.
     *
     * @var array<string, true>
     */
    private static array $logged = [];

    private ?StorageInterface $storage;

    private bool $storageUnavailable = false;

    public function __construct(
        private readonly Config $config,
        ?StorageInterface $storage = null,
    ) {
        $this->storage = $storage;
    }

    public static function fromEnvironment(): self
    {
        $path = getenv('SPAM_CHECKER_CONFIG');

        if (!\is_string($path) || $path === '') {
            $default = \dirname(__DIR__, 2) . '/config/spam-checker.php';
            $path = is_file($default) ? $default : '';
        }

        return new self($path !== '' ? Config::fromFile($path) : new Config());
    }

    /**
     * Handle the current HTTP request and terminate the script.
     */
    public function handle(): never
    {
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: no-store');

        $max = max(self::MIN_BODY_BYTES, $this->config->int('endpoint.max_body_bytes', 65536));
        $raw = file_get_contents('php://input', false, null, 0, $max + 1);

        $method = self::scalarString($_SERVER['REQUEST_METHOD'] ?? '');

        $response = $this->respond(
            $method,
            $_SERVER,
            $raw === false ? '' : $raw,
        );

        http_response_code($response['status']);

        foreach ($response['headers'] ?? [] as $name => $value) {
            header($name . ': ' . $value);
        }

        echo $response['body'];
        exit;
    }

    /**
     * Pure request handling (no network), used by {@see handle()} and by tests.
     *
     * @param  array<mixed>                                                      $server
     * @return array{status: int, body: string, headers?: array<string, string>}
     */
    public function respond(string $method, array $server, string $raw): array
    {
        if ($method !== 'POST') {
            return ['status' => 405, 'body' => $this->json(['status' => 'error', 'error' => 'method not allowed, use POST'])];
        }

        // Rate limit before authentication: a key brute-force attempt is throttled too.
        $retryAfter = $this->rateLimitRetryAfter($server);

        if ($retryAfter !== null) {
            return [
                'status' => 429,
                'body' => $this->json(['status' => 'error', 'error' => 'rate limit exceeded']),
                'headers' => ['Retry-After' => (string) $retryAfter],
            ];
        }

        $key = trim($this->config->string('endpoint.key'));
        $requireKey = $this->config->bool('endpoint.require_key', true);

        if ($requireKey && $key === '') {
            $this->warnOnce(
                'key-missing',
                '[spam-checker] endpoint.key is not configured; refusing HTTP bridge requests (503). '
                . 'Set endpoint.key, or explicitly set endpoint.require_key=false for a trusted local-only endpoint.',
            );

            return ['status' => 503, 'body' => $this->json(['status' => 'error', 'error' => 'endpoint key is not configured'])];
        }

        if ($key !== '') {
            SecretStrength::warnOnce('endpoint.key', $key);
            /** @var mixed $providedValue */
            $providedValue = $server['HTTP_X_SPAM_CHECKER_KEY'] ?? '';
            $provided = \is_string($providedValue) ? $providedValue : '';

            if (!$this->isAuthorized($provided)) {
                return ['status' => 403, 'body' => $this->json(['status' => 'error', 'error' => 'forbidden'])];
            }
        } else {
            $this->warnOnce(
                'open-endpoint',
                '[spam-checker] endpoint.require_key is false and endpoint.key is empty: '
                . 'the HTTP endpoint accepts unauthenticated requests',
            );
        }

        $max = max(self::MIN_BODY_BYTES, $this->config->int('endpoint.max_body_bytes', 65536));

        if (\strlen($raw) > $max) {
            return ['status' => 413, 'body' => $this->json(['status' => 'error', 'error' => 'request body too large'])];
        }

        if ($raw === '') {
            return ['status' => 400, 'body' => $this->json(['status' => 'error', 'error' => 'cannot read request body'])];
        }

        try {
            $rawPayload = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);

            if (!\is_array($rawPayload)) {
                throw new InvalidArgumentException('body must be a JSON object');
            }

            if ($rawPayload !== [] && array_is_list($rawPayload)) {
                throw new InvalidArgumentException('body must be a JSON object');
            }

            $payload = [];
            /** @var mixed $payloadValue */
            foreach ($rawPayload as $payloadKey => $payloadValue) {
                if (\is_string($payloadKey)) {
                    $payload = array_replace($payload, [$payloadKey => $payloadValue]);
                }
            }

            return ['status' => 200, 'body' => $this->json($this->process($payload, $server))];
        } catch (JsonException) {
            return ['status' => 400, 'body' => $this->json(['status' => 'error', 'error' => 'invalid JSON'])];
        } catch (InvalidArgumentException $exception) {
            return ['status' => 400, 'body' => $this->json(['status' => 'error', 'error' => $exception->getMessage()])];
        } catch (Throwable $exception) {
            error_log('[spam-checker] endpoint error: ' . $exception->getMessage());

            return ['status' => 500, 'body' => $this->json(['status' => 'error', 'error' => 'internal error'])];
        }
    }

    /**
     * Check a decoded payload. Kept public and free of I/O for testability.
     *
     * @param  array<string, mixed>     $payload
     * @param  array<mixed>             $server  server array of the HTTP request, when called from respond()
     * @throws InvalidArgumentException
     * @return array<string, mixed>
     */
    public function process(array $payload, array $server = []): array
    {
        /** @var mixed $formValue */
        $formValue = $payload['form'] ?? null;
        $formId = \is_string($formValue) && preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $formValue) === 1
            ? $formValue
            : 'default';

        $fields = [];
        /** @var mixed $rawFields */
        $rawFields = $payload['fields'] ?? null;
        if (\is_array($rawFields)) {
            /** @var mixed $value */
            foreach ($rawFields as $name => $value) {
                if (\is_string($name)) {
                    $fields = array_replace($fields, [$name => $value]);
                }
            }
        } else {
            /** @var mixed $value */
            foreach ($payload as $key => $value) {
                if (\in_array($key, ['form', 'context'], true)) {
                    continue;
                }
                $fields = array_replace($fields, [$key => $value]);
            }
        }

        $maxFields = max(1, min(1000, $this->config->int('endpoint.max_fields', 100)));

        if (\count($fields) > $maxFields) {
            throw new InvalidArgumentException(\sprintf('too many fields (max %d)', $maxFields));
        }

        $context = isset($payload['context']) && \is_array($payload['context']) ? $payload['context'] : [];

        $headers = [];
        if (isset($context['headers']) && \is_array($context['headers'])) {
            /** @var mixed $value */
            foreach ($context['headers'] as $name => $value) {
                if (\count($headers) >= 50) {
                    break;
                }

                if (\is_string($name) && \is_string($value) && \strlen($name) <= 100 && \strlen($value) <= 8192) {
                    $headers[strtolower($name)] = $value;
                }
            }
        }

        /** @var mixed $userAgent */
        $userAgent = $context['userAgent'] ?? $context['user_agent'] ?? '';
        if (!\is_string($userAgent)) {
            $userAgent = '';
        }
        if ($userAgent !== '') {
            $headers['user-agent'] = $userAgent;
        }

        /** @var mixed $referer */
        $referer = $context['referer'] ?? '';
        if (!\is_string($referer)) {
            $referer = '';
        }
        if ($referer !== '') {
            $headers['referer'] = $referer;
        }

        /** @var mixed $contextIp */
        $contextIp = $context['ip'] ?? '';
        if (!\is_string($contextIp) || filter_var(trim($contextIp), FILTER_VALIDATE_IP) === false) {
            $contextIp = '';
        }

        if ($contextIp !== '' && $this->config->bool('endpoint.trust_client_ip', false)) {
            $ip = trim($contextIp);
        } elseif ($server !== []) {
            $ip = ClientIp::resolve($server, $this->config);
        } else {
            // Direct library call (tests): no transport peer to resolve.
            $ip = $contextIp;
        }

        /** @var mixed $method */
        $method = $context['method'] ?? 'POST';
        if (!\is_string($method) || $method === '') {
            $method = 'POST';
        }

        /** @var mixed $uri */
        $uri = $context['page'] ?? $context['uri'] ?? '';
        if (!\is_string($uri)) {
            $uri = '';
        }

        /** @var mixed $body */
        $body = $payload['body'] ?? '';
        if (!\is_string($body)) {
            $body = '';
        }

        $now = null;
        if (
            $this->config->bool('endpoint.trust_client_time', false)
            && isset($context['now'])
            && \is_int($context['now'])
            && abs($context['now'] - time()) <= 300
        ) {
            $now = $context['now'];
        }

        $request = new RequestData(
            fields: $fields,
            ip: $ip,
            headers: $headers,
            method: $method,
            uri: $uri,
            body: $body,
            now: $now,
            formId: $formId,
        );

        $verdict = (new SpamChecker($this->config))->checkRequest($request);

        return $this->stripEvidence(['form' => $formId] + $verdict->toArray());
    }

    /**
     * Do not echo submitted values or expected honeypot names back to the
     * caller; detailed evidence stays in the server log.
     *
     * @param  array<string, mixed> $response
     * @return array<string, mixed>
     */
    private function stripEvidence(array $response): array
    {
        $checks = $response['checks'] ?? null;

        if (!\is_array($checks)) {
            return $response;
        }

        /** @var mixed $check */
        foreach ($checks as $index => $check) {
            if (!\is_array($check)) {
                continue;
            }

            /** @var mixed $evidence */
            $evidence = $check['evidence'] ?? null;
            if (!\is_array($evidence)) {
                continue;
            }

            unset(
                $evidence['match'],
                $evidence['expected'],
                $evidence['value'],
                $evidence['mixed_words'],
                $evidence['mixed_fields'],
                $evidence['runs'],
                $evidence['repeated_words'],
                $evidence['fields'],
                $evidence['autofill_field'],
            );
            $checks = array_replace($checks, [$index => array_replace($check, ['evidence' => $evidence])]);
        }

        $response['checks'] = $checks;

        return $response;
    }

    public function isAuthorized(string $providedKey): bool
    {
        $key = trim($this->config->string('endpoint.key'));

        if ($key === '') {
            return !$this->config->bool('endpoint.require_key', true);
        }

        return $providedKey !== '' && hash_equals($key, $providedKey);
    }

    /**
     * Seconds until the caller may retry when the per-IP limit is exceeded,
     * null when the request is allowed (or the limiter is disabled/unavailable).
     *
     * @param array<mixed> $server
     */
    private function rateLimitRetryAfter(array $server): ?int
    {
        if (!$this->config->bool('endpoint.rate_limit.enabled', true)) {
            return null;
        }

        $max = max(1, $this->config->int('endpoint.rate_limit.max', 30));
        $window = max(1, $this->config->int('endpoint.rate_limit.window', 60));
        $storage = $this->storage();

        if ($storage === null) {
            return null;
        }

        $ip = ClientIp::resolve($server, $this->config);
        $bucket = 'endpoint-rate:' . hash('sha256', $ip !== '' ? $ip : 'unknown');

        try {
            $count = $storage->increment($bucket, $window);
        } catch (Throwable $exception) {
            error_log('[spam-checker] endpoint rate limit unavailable, failing open: ' . $exception->getMessage());

            return null;
        }

        return $count > $max ? $window : null;
    }

    private function storage(): ?StorageInterface
    {
        if ($this->storage !== null) {
            return $this->storage;
        }

        if ($this->storageUnavailable) {
            return null;
        }

        try {
            $this->storage = SpamChecker::createStorage($this->config);
        } catch (Throwable $exception) {
            $this->storageUnavailable = true;
            error_log('[spam-checker] endpoint storage unavailable, rate limit disabled: ' . $exception->getMessage());
        }

        return $this->storage;
    }

    private function warnOnce(string $key, string $message): void
    {
        if (isset(self::$logged[$key])) {
            return;
        }

        self::$logged[$key] = true;
        error_log($message);
    }

    private static function scalarString(mixed $value): string
    {
        return \is_scalar($value) ? (string) $value : '';
    }

    /**
     * @param array<string, mixed> $data
     */
    private function json(array $data): string
    {
        return json_encode(
            $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        );
    }
}
