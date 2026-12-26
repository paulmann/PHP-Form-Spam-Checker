<?php

declare(strict_types=1);

namespace FormSpamChecker\Cli;

use Closure;
use FormSpamChecker\Config;
use FormSpamChecker\Integration\WafGuard;
use FormSpamChecker\Log\ErrorLogLogger;
use FormSpamChecker\SpamChecker;
use FormSpamChecker\Support\UriNormalizer;
use FormSpamChecker\Waf\Waf;
use FormSpamChecker\Waf\WafRequest;
use InvalidArgumentException;
use JsonException;
use Throwable;

/**
 * CLI bridge for the WAF (used by non-PHP back ends, e.g. a Node server that
 * wants every API request inspected before the application sees it).
 *
 * Input JSON: {"method":"POST","uri":"/api/lead","ip":"...","headers":{},
 * "cookies":{},"query":{},"body":"...","fields":{},"form":"lead"}
 *
 * Output JSON: {"blocked":bool,"status":"clean|suspicious|blocked","score":int,
 * "findings":[...],"reasons":[...]}
 *
 * Exit codes: 0 allow, 2 block, 3 error.
 * @psalm-api
 */
final class WafCommand
{
    /** @var Closure(string): void */
    private readonly Closure $out;

    /** @var Closure(string): void */
    private readonly Closure $err;
    /** @var Closure(): string */
    private readonly Closure $in;

    /**
     * Streams are injectable so the commands can be tested in-process without
     * spawning a child PHP process (and without covering the wrapper only).
     *
     * @param Closure(string): void|null $out
     * @param Closure(string): void|null $err
     * @param (Closure(): string)|null   $in
     */
    public function __construct(?Closure $out = null, ?Closure $err = null, ?Closure $in = null)
    {
        $this->out = $out ?? static function (string $text): void {
            fwrite(STDOUT, $text);
        };
        $this->err = $err ?? static function (string $text): void {
            fwrite(STDERR, $text);
        };
        $this->in = $in ?? static function (): string {
            $stream = stream_get_contents(STDIN);

            return $stream === false ? '' : $stream;
        };
    }
    public const int EXIT_ALLOW = 0;
    public const int EXIT_BLOCK = 2;
    public const int EXIT_ERROR = 3;

    /**
     * @param list<string> $argv
     */
    public function run(array $argv): int
    {
        try {
            $options = $this->parse(\array_slice($argv, 1));

            if (($options['help'] ?? false) === true) {
                ($this->err)(self::usage());

                return self::EXIT_ALLOW;
            }

            $configOption = $options['config'] ?? null;
            $configPath = \is_string($configOption) ? $configOption : '';
            if ($configPath === '') {
                $environmentPath = getenv('SPAM_CHECKER_CONFIG');
                $configPath = \is_string($environmentPath) ? $environmentPath : '';
            }
            $baseConfig = $configPath !== '' ? Config::fromFile($configPath) : new Config();

            $payload = $this->decode($this->readPayload($options));
            $formId = isset($payload['form']) && \is_string($payload['form']) ? $payload['form'] : 'default';
            $config = $baseConfig->form($formId);

            $request = $this->requestFromPayload($payload);

            if (!$config->bool('waf.enabled', false)) {
                $this->emit([
                    'blocked' => false,
                    'status' => 'disabled',
                    'score' => 0,
                    'findings' => [],
                    'reasons' => ['waf disabled in configuration'],
                ]);

                return self::EXIT_ALLOW;
            }

            $mode = strtolower($config->string('waf.mode', WafGuard::MODE_MONITOR));
            if (!\in_array($mode, [WafGuard::MODE_OFF, WafGuard::MODE_MONITOR, WafGuard::MODE_BLOCK], true)) {
                $mode = WafGuard::MODE_OFF;
            }

            if ($mode === WafGuard::MODE_OFF) {
                $this->emit([
                    'blocked' => false,
                    'status' => 'disabled',
                    'score' => 0,
                    'findings' => [],
                    'reasons' => ['waf mode is off in configuration'],
                ]);

                return self::EXIT_ALLOW;
            }

            $skip = self::stringList($config->get('waf.skip', []));
            if ($skip === []) {
                $skip = WafGuard::DEFAULT_SKIP;
            }

            if (!self::shouldInspect($request, $skip, self::stringList($config->get('waf.match', [])))) {
                $this->emit([
                    'blocked' => false,
                    'status' => 'clean',
                    'score' => 0,
                    'findings' => [],
                    'reasons' => ['request excluded by waf_skip/waf_match'],
                ]);

                return self::EXIT_ALLOW;
            }

            $storage = null;
            if (WafGuard::ruleEnabled($config, 'rate_limit')) {
                try {
                    $storage = SpamChecker::createStorage($config);
                } catch (Throwable $exception) {
                    error_log('[waf-cli] rate-limit storage unavailable, rule disabled: ' . $exception->getMessage());
                }
            }

            $waf = Waf::withDefaultRules(
                $config,
                null,
                $storage,
                new ErrorLogLogger('waf-cli'),
            );

            $verdict = $waf->inspect($request);
            $blocked = $mode === WafGuard::MODE_BLOCK && $verdict->isBlocked();
            $this->emit([
                'blocked' => $blocked,
                'status' => $verdict->status,
                'score' => $verdict->score,
                'findings' => array_map(
                    static fn($finding): array => $finding->toArray(),
                    $verdict->findings,
                ),
                'reasons' => $verdict->reasons(),
            ]);

            return $blocked ? self::EXIT_BLOCK : self::EXIT_ALLOW;
        } catch (Throwable $exception) {
            $this->emit([
                'blocked' => false,
                'status' => 'error',
                'score' => 0,
                'findings' => [],
                'reasons' => [$exception->getMessage()],
            ]);
            ($this->err)('waf-check: ' . $exception->getMessage() . PHP_EOL);

            return self::EXIT_ERROR;
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function requestFromPayload(array $payload): WafRequest
    {
        $headers = [];
        if (isset($payload['headers']) && \is_array($payload['headers'])) {
            /** @var mixed $value */
            foreach ($payload['headers'] as $name => $value) {
                if (\is_string($name) && \is_string($value)) {
                    $headers[strtolower($name)] = $value;
                }
            }
        }

        $cookies = [];
        if (isset($payload['cookies']) && \is_array($payload['cookies'])) {
            /** @var mixed $value */
            foreach ($payload['cookies'] as $name => $value) {
                if (\is_string($name) && \is_string($value)) {
                    $cookies[$name] = $value;
                }
            }
        }

        /** @var mixed $rawQuery */
        $rawQuery = $payload['query'] ?? null;
        /** @var mixed $rawFields */
        $rawFields = $payload['fields'] ?? null;
        $query = self::stringKeyed(\is_array($rawQuery) ? $rawQuery : []);
        $fields = self::stringKeyed(\is_array($rawFields) ? $rawFields : []);

        /** @var mixed $body */
        $body = $payload['body'] ?? '';
        if (!\is_string($body)) {
            $body = '';
        }

        $contentType = $headers['content-type'] ?? '';
        $contentLengthSource = $headers['content-length'] ?? null;
        $contentLength = \is_string($contentLengthSource) && is_numeric($contentLengthSource)
            ? (int) $contentLengthSource
            : \strlen($body);

        /** @var mixed $now */
        $now = $payload['now'] ?? null;

        /** @var mixed $method */
        $method = $payload['method'] ?? 'GET';
        if (!\is_string($method) || $method === '') {
            $method = 'GET';
        }

        /** @var mixed $uri */
        $uri = $payload['uri'] ?? '/';
        if (!\is_string($uri) || $uri === '') {
            $uri = '/';
        }

        /** @var mixed $ip */
        $ip = $payload['ip'] ?? '';
        if (!\is_string($ip)) {
            $ip = '';
        }

        /** @var mixed $formId */
        $formId = $payload['form'] ?? 'default';
        if (!\is_string($formId)) {
            $formId = 'default';
        }

        return new WafRequest(
            method: strtoupper($method),
            uri: $uri,
            ip: $ip,
            body: $body,
            contentType: $contentType,
            contentLength: $contentLength,
            headers: $headers,
            cookies: $cookies,
            query: $query,
            fields: $fields,
            now: \is_int($now) ? $now : null,
            formId: $formId,
        );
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

    /**
     * @param  mixed        $value
     * @return list<string>
     */
    private static function stringList(mixed $value): array
    {
        if (\is_string($value)) {
            return trim($value) === '' ? [] : [$value];
        }

        if (!\is_array($value)) {
            return [];
        }

        $result = [];
        /** @var mixed $item */
        foreach ($value as $item) {
            if (\is_string($item) && $item !== '') {
                $result[] = $item;
            }
        }

        return $result;
    }

    /**
     * Mirror WafGuard::shouldInspect(): waf_skip / waf_match filter the
     * request before the rules run.
     *
     * @param list<string> $skip
     * @param list<string> $match
     */
    private static function shouldInspect(WafRequest $request, array $skip, array $match): bool
    {
        $rawUri = $request->uri;
        $rawPath = $request->path();
        $normalizedUri = UriNormalizer::normalize($rawUri);
        $normalizedPath = UriNormalizer::normalize($rawPath);

        foreach ($skip as $pattern) {
            if (self::matches($pattern, $normalizedUri) || self::matches($pattern, $normalizedPath)) {
                return false;
            }
        }

        if ($match === []) {
            return true;
        }

        foreach ($match as $pattern) {
            if (
                self::matches($pattern, $rawUri)
                || self::matches($pattern, $rawPath)
                || self::matches($pattern, $normalizedUri)
                || self::matches($pattern, $normalizedPath)
            ) {
                return true;
            }
        }

        return false;
    }

    private static function matches(string $pattern, string $uri): bool
    {
        if ($pattern === '') {
            return false;
        }

        return @preg_match($pattern, $uri) === 1;
    }

    /**
     * @param  list<string>               $args
     * @throws InvalidArgumentException
     * @return array<string, string|bool>
     */
    private function parse(array $args): array
    {
        $options = [];
        $positional = [];

        foreach ($args as $arg) {
            if ($arg === '--help' || $arg === '-h') {
                $options['help'] = true;
                continue;
            }

            if ($arg === '--stdin') {
                $options['stdin'] = true;
                continue;
            }

            if (str_starts_with($arg, '--')) {
                $equals = strpos($arg, '=');
                if ($equals === false) {
                    throw new InvalidArgumentException(\sprintf('Option "%s" requires a value (--name=value).', $arg));
                }

                $name = substr($arg, 2, $equals - 2);
                $value = substr($arg, $equals + 1);

                if (!\in_array($name, ['config', 'json', 'base64'], true)) {
                    throw new InvalidArgumentException(\sprintf('Unknown option "--%s".', $name));
                }

                $options[$name] = $value;
                continue;
            }

            $positional[] = $arg;
        }

        if ($positional !== []) {
            if (\count($positional) > 1) {
                throw new InvalidArgumentException('Only one positional payload is allowed.');
            }
            $options['positional'] = $positional[0];
        }

        return $options;
    }

    /**
     * @param  array<string, string|bool> $options
     * @throws InvalidArgumentException
     */
    private function readPayload(array $options): string
    {
        foreach (['json', 'base64', 'positional'] as $source) {
            $raw = $options[$source] ?? null;
            if (\is_string($raw)) {
                if ($source === 'json') {
                    return $raw;
                }

                $decoded = base64_decode($raw, true);
                if ($decoded === false) {
                    $label = $source === 'positional' ? 'the positional argument' : '--' . $source;

                    throw new InvalidArgumentException(\sprintf('Payload in %s is not valid base64.', $label));
                }

                return $decoded;
            }
        }

        if (($options['stdin'] ?? false) === true || self::pipedStdinHasData()) {
            $stdin = ($this->in)();
            if (trim($stdin) !== '') {
                return $stdin;
            }
        }

        throw new InvalidArgumentException('No payload: pass --json=, --base64=, a base64 argument or data on STDIN.');
    }

    /**
     * Piped STDIN is read automatically only when bytes are already waiting:
     * an inherited open pipe with no data must not block forever.
     */
    private static function pipedStdinHasData(): bool
    {
        if (!\defined('STDIN') || stream_isatty(STDIN)) {
            return false;
        }

        $read = [STDIN];
        $write = [];
        $except = [];
        $ready = @stream_select($read, $write, $except, 0, 0);

        // stream_select() cannot inspect pipes on Windows: fall back to reading.
        return $ready === false || $ready > 0;
    }

    /**
     * @throws InvalidArgumentException
     * @return array<string, mixed>
     */
    private function decode(string $raw): array
    {
        try {
            /** @var mixed $data */
            $data = json_decode(trim($raw), true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException('Payload is not valid JSON: ' . $exception->getMessage());
        }

        if (!\is_array($data)) {
            throw new InvalidArgumentException('Payload must be a JSON object.');
        }

        if ($data !== [] && array_is_list($data)) {
            throw new InvalidArgumentException('Payload must be a JSON object.');
        }

        /** @var array<string, mixed> $payload */
        $payload = [];
        /** @var mixed $value */
        foreach ($data as $key => $value) {
            if (\is_string($key)) {
                $payload = array_replace($payload, [$key => $value]);
            }
        }

        return $payload;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function emit(array $payload): void
    {
        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);

        ($this->out)(($json === false ? '{"blocked":false,"status":"error","score":0,"findings":[],"reasons":["result encoding failed"]}' : $json) . PHP_EOL);
    }

    public static function usage(): string
    {
        return <<<'TXT'
Usage: php bin/waf-check [options] [BASE64_PAYLOAD]

  --config=PATH    configuration file (PHP array, JSON or shared-guard site config)
  --json=JSON      inline JSON payload
  --base64=DATA    base64-encoded JSON payload
  --stdin          read the payload from STDIN
  --help           show this help

Payload: {"method":"POST","uri":"/api/lead","ip":"...","headers":{},
          "cookies":{},"query":{},"body":"...","fields":{},"form":"lead"}
Exit codes: 0 allow, 2 block, 3 error.

TXT;
    }
}
