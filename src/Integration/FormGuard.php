<?php

declare(strict_types=1);

namespace FormSpamChecker\Integration;

use FormSpamChecker\Config;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\SpamChecker;
use FormSpamChecker\Support\UriNormalizer;
use InvalidArgumentException;
use Throwable;

/**
 * Drop-in guard for existing PHP sites, loaded from the shared module
 * directory (/var/www/lib/PHP-Form-Spam-Checker).
 *
 * A site only needs one line at the top of its form handler:
 *
 *     require '/var/www/lib/PHP-Form-Spam-Checker/integrations/guard.php';
 *
 * and a per-site configuration file `config/sites/<host>.php`. The guard
 * ignores everything that is not a matching POST request, so including it in a
 * front controller is safe: static pages, GET requests and admin URLs pass
 * through untouched.
 *
 * Modes: off (nothing runs), shadow (verdict computed and logged, request
 * always passes), enforce (spam is answered and the application never sees it).
 * @psalm-api
 */
final class FormGuard
{
    public const string MODE_OFF = 'off';
    public const string MODE_SHADOW = 'shadow';
    public const string MODE_ENFORCE = 'enforce';

    /**
     * Whether this request already produced a rejected-submission record.
     *
     * run() captures before calling reject(); the flag keeps an explicit
     * reject() call from a front controller from writing a second record.
     */
    private bool $captured = false;

    /**
     * @param list<string>                                            $match    regexes; empty means "any POST request"
     * @param list<string>                                            $skip     regexes that always pass through
     * @param array{location: string, status: int, flag: string}|null $redirect parsed `response = redirect` options
     */
    private function __construct(
        private readonly string $site,
        private readonly string $mode,
        private readonly array $match,
        private readonly array $skip,
        private readonly string $formId,
        private readonly string $responseType,
        private readonly ?array $redirect,
        private readonly SpamChecker $checker,
        private readonly Config $config,
    ) {}

    public static function boot(?string $site = null, ?string $configDir = null): self
    {
        $configDir ??= \dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'sites';
        $site ??= self::detectSite();

        try {
            $located = SiteConfig::locate($site, $configDir);
        } catch (Throwable $exception) {
            error_log(\sprintf('[spam-guard] cannot load config for %s: %s', $site, $exception->getMessage()));

            return self::disabled($site);
        }

        if ($located === null) {
            return self::disabled($site);
        }

        $file = $located['file'];
        $raw = $located['raw'];

        if (!\is_array($raw)) {
            error_log(\sprintf('[spam-guard] config %s must return an array', $file));

            return self::disabled($site);
        }

        /** @var mixed $modeValue */
        $modeValue = $raw['mode'] ?? self::MODE_OFF;
        $mode = \is_string($modeValue) ? strtolower($modeValue) : self::MODE_OFF;
        if (!\in_array($mode, [self::MODE_OFF, self::MODE_SHADOW, self::MODE_ENFORCE], true)) {
            $mode = self::MODE_OFF;
        }

        $values = [];
        /** @var mixed $rawValues */
        $rawValues = $raw['config'] ?? null;
        if (\is_array($rawValues)) {
            /** @var mixed $value */
            foreach ($rawValues as $key => $value) {
                if (\is_string($key)) {
                    $values = array_replace($values, [$key => $value]);
                }
            }
        }

        /** @var mixed $auto */
        $auto = $raw['auto'] ?? $values['auto'] ?? false;
        $values['auto'] = \is_bool($auto) ? $auto : filter_var($auto, FILTER_VALIDATE_BOOL) === true;

        /** @var mixed $rawSite */
        $rawSite = $raw['site'] ?? null;
        $configuredSite = \is_string($rawSite) && trim($rawSite) !== '' ? trim($rawSite) : '';

        if ($configuredSite !== '') {
            $resolvedSite = $configuredSite;
        } elseif ($located['source'] === 'default' || !SiteConfig::isValidHost(SiteConfig::normaliseHost($site))) {
            // Unknown hosts all fall back to default.php: sharing one "default"
            // slug prevents unbounded per-Host directory/file creation.
            $resolvedSite = 'default';
        } else {
            $resolvedSite = $site;
        }

        $varDir = \dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'var';
        $slug = SiteConfig::slug($resolvedSite);

        if (($values['storage'] ?? null) === null) {
            $values = array_replace($values, ['storage' => [
                'driver' => 'file',
                'path' => $varDir . DIRECTORY_SEPARATOR . 'sites' . DIRECTORY_SEPARATOR . $slug,
            ]]);
        }

        if (($values['log'] ?? null) === null) {
            $values = array_replace($values, ['log' => [
                'enabled' => true,
                'path' => $varDir . DIRECTORY_SEPARATOR . 'log' . DIRECTORY_SEPARATOR . $slug . '.jsonl',
                'pii' => false,
            ]]);
        }

        $config = new Config($values);

        /** @var mixed $formValue */
        $formValue = $raw['form'] ?? 'default';

        /** @var mixed $responseValue */
        $responseValue = $raw['response'] ?? 'auto';
        $responseType = \is_string($responseValue) ? strtolower($responseValue) : 'auto';
        if (!\in_array($responseType, ['auto', 'json', 'html', 'silent', 'redirect'], true)) {
            $responseType = 'auto';
        }

        $redirect = null;
        if ($responseType === 'redirect') {
            $redirect = self::redirectOptions($raw['redirect'] ?? null);
            if ($redirect === null) {
                error_log('[spam-guard] response is "redirect" but redirect.location is missing or not a local path; falling back to the HTML page');
                $responseType = 'html';
            }
        }

        return new self(
            site: $resolvedSite,
            mode: $mode,
            match: self::stringList($raw['match'] ?? []),
            skip: self::stringList($raw['skip'] ?? []),
            formId: \is_string($formValue) ? $formValue : 'default',
            responseType: $responseType,
            redirect: $redirect,
            checker: new SpamChecker($config),
            config: $config,
        );
    }

    public function site(): string
    {
        return $this->site;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function formId(): string
    {
        return $this->formId;
    }

    public function config(): Config
    {
        return $this->config;
    }

    /**
     * @param array<string, mixed> $server
     * @param array<string, mixed> $fields
     */
    public function shouldHandle(array $server, array $fields): bool
    {
        if ($this->mode === self::MODE_OFF) {
            return false;
        }

        $requestMethod = $server['REQUEST_METHOD'] ?? 'GET';
        if (!\is_string($requestMethod) || strtoupper($requestMethod) !== 'POST') {
            return false;
        }

        if ($fields === []) {
            return false;
        }

        /** @var mixed $uriValue */
        $uriValue = $server['REQUEST_URI'] ?? '';
        $uri = \is_string($uriValue) ? $uriValue : '';
        $normalized = UriNormalizer::normalize($uri);

        foreach ($this->skip as $pattern) {
            if ($this->matches($pattern, $normalized)) {
                return false;
            }
        }

        if ($this->match === []) {
            return true;
        }

        foreach ($this->match as $pattern) {
            if ($this->matches($pattern, $uri) || $this->matches($pattern, $normalized)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<string, mixed>     $server
     * @param  array<string, mixed>     $fields
     * @throws InvalidArgumentException
     */
    public function evaluate(array $server, array $fields): Verdict
    {
        return $this->checker->checkRequest(
            RequestData::fromGlobals($server, $fields, $this->formId, $this->config),
        );
    }

    /**
     * @param array<string, mixed>|null $server
     * @param array<string, mixed>|null $fields
     */
    public function run(?array $server = null, ?array $fields = null): false
    {
        if ($server === null) {
            /** @var array<string, mixed> $server */
            $server = $_SERVER;
        }

        if ($fields === null) {
            /** @var array<string, mixed> $fields */
            $fields = $_POST;
        }

        if (!$this->shouldHandle($server, $fields)) {
            return false;
        }

        try {
            $verdict = $this->evaluate($server, $fields);
        } catch (Throwable $exception) {
            error_log('[spam-guard] evaluation failed: ' . $exception->getMessage());

            return false;
        }

        if ($this->mode === self::MODE_SHADOW || !$verdict->isSpam()) {
            // Suspicious never blocks. Persist it only on explicit request:
            // the borderline population is useful for tuning, but a default
            // registry should only grow on real rejections.
            if ($this->config->bool('rejected.capture_suspicious', false) && $verdict->isSuspicious()) {
                $this->captureRejected($verdict, $server, $fields, false);
            }

            return false;
        }

        // The submission is about to be answered and lost: persist it first.
        // captureRejected() is fail-open, so a broken registry still blocks the
        // spam exactly as before.
        $this->captureRejected($verdict, $server, $fields);

        $this->reject($verdict, $server, $fields);
    }

    /**
     * Build the response for a spam submission without producing output.
     * Kept separate from {@see reject()} so the response matrix (json/html/
     * silent, auto-detection, status codes) is unit-testable.
     *
     * @param  array<string, mixed>                                             $server
     * @return array{status: int, headers: array<string, string>, body: string}
     * @psalm-suppress UnusedParam
     */
    public function buildResponse(Verdict $verdict, array $server = []): array
    {
        $type = $this->responseType;

        if ($type === 'auto') {
            /** @var mixed $acceptValue */
            $acceptValue = $server['HTTP_ACCEPT'] ?? $_SERVER['HTTP_ACCEPT'] ?? '';
            $accept = \is_string($acceptValue) ? $acceptValue : '';

            /** @var mixed $uriValue */
            $uriValue = $server['REQUEST_URI'] ?? $_SERVER['REQUEST_URI'] ?? '';
            $uri = \is_string($uriValue) ? $uriValue : '';

            /** @var mixed $requestedWithValue */
            $requestedWithValue = $server['HTTP_X_REQUESTED_WITH'] ?? $_SERVER['HTTP_X_REQUESTED_WITH'] ?? '';
            $ajax = \is_string($requestedWithValue) && strtolower(trim($requestedWithValue)) === 'xmlhttprequest';

            $type = $ajax || str_contains($accept, 'application/json') || preg_match('#/(api|ajax|json)(/|\.|$)#i', $uri) === 1
                ? 'json'
                : 'html';
        }

        if ($type === 'redirect' && $this->redirect !== null) {
            return [
                'status' => $this->redirect['status'],
                'headers' => [
                    'X-Spam-Guard' => 'blocked',
                    'Cache-Control' => 'no-store',
                    'Location' => self::redirectLocation($this->redirect),
                ],
                'body' => '',
            ];
        }

        $headers = ['X-Spam-Guard' => 'blocked', 'Cache-Control' => 'no-store'];

        if ($type === 'silent') {
            return ['status' => 200, 'headers' => $headers, 'body' => ''];
        }

        if ($type === 'json') {
            $body = json_encode([
                'ok' => false,
                'error' => 'spam_detected',
                'message' => 'Заявка отклонена антиспам-проверкой.',
            ], JSON_UNESCAPED_UNICODE);

            return [
                'status' => 400,
                'headers' => $headers + ['Content-Type' => 'application/json; charset=utf-8'],
                'body' => $body === false ? '{}' : $body,
            ];
        }

        return [
            'status' => 400,
            'headers' => $headers + ['Content-Type' => 'text/html; charset=utf-8'],
            'body' => '<!doctype html><meta charset="utf-8"><title>Заявка отклонена</title>'
                . '<p>Заявка отклонена антиспам-проверкой. Если это ошибка, напишите нам обычной почтой.</p>',
        ];
    }

    /**
     * Persist the rejected submission in the registry of unsent forms.
     *
     * Public so that a front controller which builds its own blocking response
     * can capture without terminating. Fail-open: returns null and logs when the
     * registry is disabled or unavailable, and never changes the verdict.
     *
     * @param  array<string, mixed>|null $server raw $_SERVER (null = superglobal)
     * @param  array<string, mixed>|null $fields raw $_POST (null = superglobal)
     * @param  array<string, mixed>|null $files  raw $_FILES (null = superglobal)
     * @return array<string, mixed>|null the stored record, if any
     */
    public function captureRejected(
        Verdict $verdict,
        ?array $server = null,
        ?array $fields = null,
        bool $wouldReject = true,
        ?array $files = null,
    ): ?array {
        if (!$this->config->bool('rejected.enabled', true)) {
            return null;
        }

        if (!$verdict->isSpam() && !$verdict->isSuspicious()) {
            return null;
        }

        if ($verdict->isSuspicious() && !$this->config->bool('rejected.capture_suspicious', false)) {
            return null;
        }

        try {
            $server ??= self::stringKeyed($_SERVER);

            if ($fields === null) {
                /** @var array<string, mixed> $fields */
                $fields = $_POST;
            }

            if ($files === null) {
                /** @var array<string, mixed> $files */
                $files = $_FILES;
            }

            $request = RequestData::fromGlobals($server, $fields, $this->formId, $this->config);
            $record = RejectedStore::capture(
                $request,
                $this->config,
                $verdict,
                $this->site,
                $this->formId,
                $verdict->isSpam() ? RejectedStore::REASON_SPAM : RejectedStore::REASON_SUSPICIOUS,
                $server,
                $files,
                $wouldReject,
            );

            if ($record !== null) {
                $this->captured = true;
            }

            return $record;
        } catch (Throwable $exception) {
            error_log('[spam-guard] rejected-submission capture failed (fail open): ' . $exception->getMessage());

            return null;
        }
    }

    /**
     * Answer a spam submission and terminate.
     *
     * @param array<string, mixed>      $server
     * @param array<string, mixed>|null $fields raw $_POST of the blocked request
     */
    public function reject(Verdict $verdict, array $server = [], ?array $fields = null): never
    {
        // A front controller may call reject() directly; capture here too, but
        // never twice for the same request.
        if (!$this->captured) {
            $this->captureRejected($verdict, $server, $fields);
        }

        /** @var mixed $requestUri */
        $requestUri = $server['REQUEST_URI'] ?? $_SERVER['REQUEST_URI'] ?? '';
        if (!\is_string($requestUri)) {
            $requestUri = '';
        }

        /** @var mixed $remoteAddress */
        $remoteAddress = $server['REMOTE_ADDR'] ?? $_SERVER['REMOTE_ADDR'] ?? '';
        if (!\is_string($remoteAddress)) {
            $remoteAddress = '';
        }

        error_log(\sprintf(
            '[spam-guard] blocked %s %s from %s: score=%d %s',
            $this->site,
            $requestUri,
            $remoteAddress,
            $verdict->score,
            implode('; ', $verdict->reasons()),
        ));

        $response = $this->buildResponse($verdict, $server);

        if (!headers_sent()) {
            http_response_code($response['status']);
            foreach ($response['headers'] as $name => $value) {
                header($name . ': ' . $value);
            }
        }

        echo $response['body'];

        exit;
    }
    /**
     * @param  array<string, mixed>     $fields
     * @param  array<string, mixed>     $server
     * @throws InvalidArgumentException
     */
    public static function evaluateFor(
        string $site,
        array $fields,
        array $server,
        ?string $formId = null,
        ?string $configDir = null,
    ): Verdict {
        $guard = self::boot($site, $configDir);

        if ($formId !== null) {
            $guard = $guard->withFormId($formId);
        }

        return $guard->evaluate($server, $fields);
    }

    private function withFormId(string $formId): self
    {
        return new self(
            $this->site,
            $this->mode,
            $this->match,
            $this->skip,
            $formId,
            $this->responseType,
            $this->redirect,
            $this->checker,
            $this->config,
        );
    }

    private static function disabled(string $site): self
    {
        return new self(
            site: $site,
            mode: self::MODE_OFF,
            match: [],
            skip: [],
            formId: 'default',
            responseType: 'auto',
            redirect: null,
            checker: new SpamChecker(new Config()),
            config: new Config(),
        );
    }

    /**
     * @return array{location: string, status: int, flag: string}|null null when the location is not a local path
     */
    private static function redirectOptions(mixed $raw): ?array
    {
        if (!\is_array($raw)) {
            return null;
        }

        /** @var mixed $locationValue */
        $locationValue = $raw['location'] ?? null;
        $location = \is_string($locationValue) ? trim($locationValue) : '';
        if (
            $location === ''
            || !str_starts_with($location, '/')
            || str_starts_with($location, '//')
            || str_contains($location, '\\')
            || preg_match('/[\x00-\x1f\x7f]/', $location) === 1
        ) {
            return null;
        }

        /** @var mixed $status */
        $status = $raw['status'] ?? 303;
        if (!\is_int($status) || $status < 300 || $status > 399) {
            $status = 303;
        }

        /** @var mixed $flag */
        $flag = $raw['flag'] ?? '';
        if (!\is_string($flag)) {
            $flag = '';
        }

        return ['location' => $location, 'status' => $status, 'flag' => trim($flag)];
    }

    /**
     * @param array{location: string, status: int, flag: string} $redirect
     */
    private static function redirectLocation(array $redirect): string
    {
        if ($redirect['flag'] === '') {
            return $redirect['location'];
        }

        $location = $redirect['location'];
        $fragment = '';
        $hash = strpos($location, '#');
        if ($hash !== false) {
            $fragment = substr($location, $hash);
            $location = substr($location, 0, $hash);
        }

        $separator = str_contains($location, '?') ? '&' : '?';

        return $location . $separator . rawurlencode($redirect['flag']) . '=1' . $fragment;
    }

    private static function detectSite(): string
    {
        $host = self::scalarString($_SERVER['HTTP_HOST'] ?? '');

        if ($host === '') {
            return 'default';
        }

        return strtolower(preg_replace('/:\d+$/', '', $host) ?? $host);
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

    private static function scalarString(mixed $value): string
    {
        return \is_scalar($value) ? (string) $value : '';
    }

    /**
     * @param  mixed        $value
     * @return list<string>
     */
    private static function stringList(mixed $value): array
    {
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

    private function matches(string $pattern, string $uri): bool
    {
        if ($pattern === '') {
            return false;
        }

        $result = @preg_match($pattern, $uri);

        if ($result === false) {
            /** @var array<string, true> $warned */
            static $warned = [];
            if (!isset($warned[$pattern])) {
                $warned[$pattern] = true;
                error_log('[spam-guard] invalid match/skip regular expression: ' . $pattern);
            }

            return false;
        }

        return $result === 1;
    }
}
