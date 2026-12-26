<?php

declare(strict_types=1);

namespace FormSpamChecker\Cli;

use Closure;
use FormSpamChecker\Behavioral\Honeypot;
use FormSpamChecker\Config;
use FormSpamChecker\Integration\RejectedStore;
use FormSpamChecker\Integration\SiteConfig;
use FormSpamChecker\Support\ClientIp;
use FormSpamChecker\Support\FieldFilter;
use FormSpamChecker\Support\LanguagePolicy;
use FormSpamChecker\Support\PathAccess;
use FormSpamChecker\Support\SecretStrength;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Integration diagnostics without real traffic.
 *
 * Answers "what will the guard do with this configuration?" before a form is
 * posted: validates syntax and types, reports unknown keys (the runtime still
 * ignores them), names the config file selected for a site (aliases included),
 * shows mode / form / response / match / skip, the enabled checks with their
 * fields, the effective `language` filter, and whether storage, log, cache,
 * fail2ban log and the rejected registry are accessible — by the current
 * process or, on POSIX with `--user`, by the PHP-FPM user of the site.
 *
 * Usage: php bin/spam-doctor [--config=PATH] [--site=HOST] [--dir=DIR]
 *                            [--user=USER] [--json]
 *
 * Exit codes: 0 everything is fine; 1 warning or configuration problem;
 * 2 fatal error (config unreadable, invalid return value, unknown user,
 * bad usage).
 * @psalm-api
 */
final class DoctorCommand
{
    public const int EXIT_OK = 0;
    public const int EXIT_WARN = 1;
    public const int EXIT_FATAL = 2;

    /** @var list<string> */
    private const array VALUE_OPTIONS = ['config', 'site', 'dir', 'user'];

    /** @var list<string> */
    private const array FLAGS = ['json', 'help'];

    /**
     * Top-level keys of a shared-guard site configuration.
     *
     * @var list<string>
     */
    private const array SITE_KEYS = [
        'site', 'aliases', 'hosts', 'mode', 'form', 'response', 'redirect', 'auto',
        'match', 'skip', 'config',
        'waf_mode', 'waf_skip', 'waf_match', 'waf_response',
    ];

    /** @var Closure(string): void */
    private readonly Closure $out;

    /** @var Closure(string): void */
    private readonly Closure $err;

    /**
     * @param Closure(string): void|null $out
     * @param Closure(string): void|null $err
     */
    public function __construct(?Closure $out = null, ?Closure $err = null)
    {
        $this->out = $out ?? self::writeOut(...);
        $this->err = $err ?? self::writeErr(...);
    }

    private static function writeOut(string $text): void
    {
        fwrite(STDOUT, $text);
    }

    private static function writeErr(string $text): void
    {
        fwrite(STDERR, $text);
    }

    /**
     * @param list<string> $argv
     */
    public function run(array $argv): int
    {
        try {
            $options = $this->parse(\array_slice($argv, 1));
        } catch (InvalidArgumentException $exception) {
            ($this->err)('spam-doctor: ' . $exception->getMessage() . PHP_EOL . PHP_EOL . self::usage());

            return self::EXIT_FATAL;
        }

        if (($options['help'] ?? false) === true) {
            ($this->err)(self::usage());

            return self::EXIT_OK;
        }

        $json = ($options['json'] ?? false) === true;

        try {
            $report = $this->diagnose($options);
        } catch (Throwable $exception) {
            if ($json) {
                $this->emitJson([
                    'ok' => false,
                    'exit_code' => self::EXIT_FATAL,
                    'warnings' => [],
                    'errors' => [$exception->getMessage()],
                ]);
            } else {
                ($this->err)('spam-doctor: ' . $exception->getMessage() . PHP_EOL);
            }

            return self::EXIT_FATAL;
        }

        /** @var list<string> $warnings */
        $warnings = $report['warnings'];
        $code = $warnings === [] ? self::EXIT_OK : self::EXIT_WARN;
        $report['exit_code'] = $code;
        $report['ok'] = $code === self::EXIT_OK;

        if ($json) {
            $this->emitJson($report);
        } else {
            $this->render($report);
        }

        return $code;
    }

    /**
     * Resolve `--user`: null when absent or when the platform has no POSIX lookup
     * (a warning is added), fatal for an unknown account.
     *
     * @param  list<string>     $warnings
     * @throws RuntimeException
     */
    private function resolveUser(string $user, array &$warnings): ?string
    {
        if ($user === '') {
            return null;
        }

        $posix = \function_exists('posix_getpwnam');
        $warnings = $posix ? $warnings : [...$warnings, '--user is ignored: POSIX user lookup is not available on this platform'];

        if ($posix && !PathAccess::userExists($user)) {
            throw new RuntimeException(\sprintf('unknown user "%s"', $user));
        }

        return $posix ? $user : null;
    }

    /**
     * @param  array<string, string|bool> $options
     * @throws RuntimeException
     * @return array<string, mixed>
     */
    private function diagnose(array $options): array
    {
        $warnings = [];

        $site = $this->optionString($options, 'site');
        $dir = $this->optionString($options, 'dir');
        if ($dir === '') {
            $dir = \dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'sites';
        }

        $configPath = $this->optionString($options, 'config');
        $user = $this->optionString($options, 'user');

        $targetUser = $this->resolveUser($user, $warnings);

        if ($configPath !== '') {
            if (!is_file($configPath)) {
                throw new RuntimeException('config file not found: ' . $configPath);
            }

            /** @var mixed $raw */
            $raw = SiteConfig::load($configPath);
            $file = $configPath;
            $source = 'explicit';
        } else {
            if ($site !== '') {
                $located = SiteConfig::locate($site, $dir);
            } else {
                $defaultFile = $dir . DIRECTORY_SEPARATOR . 'default.php';
                $located = is_file($defaultFile)
                    ? ['file' => $defaultFile, 'source' => 'default', 'raw' => SiteConfig::load($defaultFile)]
                    : null;
            }

            if ($located === null) {
                throw new RuntimeException(\sprintf(
                    'no configuration found for %s in %s',
                    $site !== '' ? 'site "' . $site . '"' : 'default',
                    $dir,
                ));
            }

            $file = $located['file'];
            $source = $located['source'];
            /** @var mixed $raw */
            $raw = $located['raw'];

            if ($site !== '' && $source === 'default') {
                $warnings[] = \sprintf('no config file matches host "%s"; default.php is used (mode may be off)', $site);
            }
        }

        if (!\is_array($raw)) {
            throw new RuntimeException('config file must return an array: ' . $file);
        }

        $raw = self::stringKeyed($raw);
        $isSiteConfig = self::isSiteConfig($raw);

        $values = [];
        if ($isSiteConfig) {
            if (isset($raw['config']) && \is_array($raw['config'])) {
                $values = self::stringKeyed($raw['config']);
            }
        } else {
            $values = $raw;
        }

        /** @var mixed $canonicalRaw */
        $canonicalRaw = $isSiteConfig ? ($raw['site'] ?? null) : null;
        if (\is_string($canonicalRaw) && trim($canonicalRaw) !== '') {
            $canonical = trim($canonicalRaw);
        } elseif ($site !== '') {
            $canonical = SiteConfig::normaliseHost($site);
        } elseif ($isSiteConfig) {
            $canonical = basename($file, '.php');
        } else {
            $canonical = 'default';
        }

        // The guard defaults storage and logging into the module's var/ tree
        // for a site config; apply the same defaults here so the paths reported
        // are the paths the guard actually uses.
        if ($isSiteConfig) {
            $varDir = \dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'var';
            $slug = SiteConfig::slug($canonical);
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
        }

        $config = new Config($values);
        $defaults = Config::defaults();

        if ($isSiteConfig) {
            foreach (array_keys($raw) as $key) {
                if (!\in_array($key, self::SITE_KEYS, true)) {
                    $warnings[] = \sprintf('unknown config key: %s', $key);
                }
            }
        }

        self::checkUnknownKeys($values, $defaults, $defaults, '', $warnings);

        $mode = null;
        $form = null;
        $response = null;
        $match = [];
        $skip = [];
        $aliases = [];
        $redirect = null;

        if ($isSiteConfig) {
            /** @var mixed $modeRaw */
            $modeRaw = $raw['mode'] ?? 'off';
            if (\is_string($modeRaw) && \in_array(strtolower($modeRaw), ['off', 'shadow', 'enforce'], true)) {
                $mode = strtolower($modeRaw);
            } else {
                $warnings[] = \sprintf(
                    'invalid mode %s (expected off, shadow or enforce); the guard runs as off',
                    self::describe($modeRaw),
                );
                $mode = 'off';
            }

            /** @var mixed $formRaw */
            $formRaw = $raw['form'] ?? 'default';
            $form = \is_string($formRaw) && $formRaw !== '' ? $formRaw : 'default';

            $responseTypes = ['auto', 'json', 'html', 'silent', 'redirect'];
            /** @var mixed $responseRaw */
            $responseRaw = $raw['response'] ?? 'auto';
            if (\is_string($responseRaw) && \in_array(strtolower($responseRaw), $responseTypes, true)) {
                $response = strtolower($responseRaw);
            } else {
                $warnings[] = \sprintf(
                    'invalid response %s (expected %s); using auto',
                    self::describe($responseRaw),
                    implode(', ', $responseTypes),
                );
                $response = 'auto';
            }

            $match = self::regexList($raw['match'] ?? [], 'match', $warnings);
            $skip = self::regexList($raw['skip'] ?? [], 'skip', $warnings);

            foreach (['aliases', 'hosts'] as $key) {
                foreach (self::stringList($raw[$key] ?? []) as $alias) {
                    $aliases[] = SiteConfig::normaliseHost($alias);
                }
            }

            $aliases = array_values(array_unique($aliases));

            if ($response === 'redirect') {
                $redirect = self::redirectReport($raw['redirect'] ?? null, $warnings);
            }
        }

        $wafEnabled = $config->bool('waf.enabled', false);
        /** @var mixed $wafModeRaw */
        $wafModeRaw = $isSiteConfig ? ($raw['waf_mode'] ?? null) : null;
        $wafMode = \is_string($wafModeRaw) ? strtolower(trim($wafModeRaw)) : '';
        if ($wafMode === '') {
            $wafMode = strtolower($config->string('waf.mode', 'monitor'));
        }

        if (!\in_array($wafMode, ['off', 'monitor', 'block'], true)) {
            $warnings[] = \sprintf(
                'invalid WAF mode %s (expected off, monitor or block); the WAF runs as off',
                self::describe($wafMode),
            );
            $wafMode = 'off';
        }

        /** @var mixed $wafResponseRaw */
        $wafResponseRaw = $isSiteConfig ? ($raw['waf_response'] ?? null) : null;
        $wafResponse = \is_string($wafResponseRaw) ? strtolower(trim($wafResponseRaw)) : '';
        if ($wafResponse === '') {
            $wafResponse = strtolower($config->string('waf.response', 'auto'));
        }
        if (!\in_array($wafResponse, ['auto', 'json', 'html', 'silent'], true)) {
            $warnings[] = \sprintf(
                'invalid waf_response %s (expected auto, json, html or silent); using auto',
                self::describe($wafResponse),
            );
            $wafResponse = 'auto';
        }

        self::checkValueTypes($config, $warnings);

        $policy = LanguagePolicy::fromConfig($config, false);
        foreach ($policy->warnings as $warning) {
            $warnings[] = 'language: ' . $warning;
        }

        $checks = $this->checks($config, $policy);
        $paths = $this->paths($config, $canonical, $targetUser, $warnings);

        $endpointExplicit = $isSiteConfig
            ? isset($raw['config']) && \is_array($raw['config']) && \array_key_exists('endpoint', $raw['config'])
            : \array_key_exists('endpoint', $values);
        $endpointKey = trim($config->string('endpoint.key'));
        $endpointRequireKey = $config->bool('endpoint.require_key', true);

        if ($endpointExplicit && $endpointRequireKey && $endpointKey === '') {
            $warnings[] = 'endpoint.key is empty while endpoint.require_key is true; the HTTP endpoint answers 503 (set endpoint.key or explicitly endpoint.require_key=false)';
        }

        $secrets = [
            'time_trap.secret' => $config->string('time_trap.secret'),
            'behavioral.honeypot.secret' => $config->string('behavioral.honeypot.secret'),
            'behavioral.js_challenge.secret' => $config->string('behavioral.js_challenge.secret'),
            'endpoint.key' => $endpointKey,
        ];

        foreach ($secrets as $secretName => $secretValue) {
            if ($secretValue === '' || ($secretName === 'time_trap.secret' && mb_strlen($secretValue) < 16)) {
                continue;
            }

            $weak = SecretStrength::warning($secretName, $secretValue);

            if ($weak !== null) {
                $warnings[] = $weak;
            }
        }

        $notices = [];

        if (ClientIp::trustedProxies($config) === []) {
            $notices[] = 'ip.trusted_proxies is empty: X-Forwarded-For, X-Real-IP and CF-Connecting-IP headers are ignored (set ip.trusted_proxies when the site sits behind a reverse proxy)';
        }

        return [
            'ok' => false,
            'exit_code' => self::EXIT_OK,
            'site' => $canonical,
            'config_file' => $file,
            'config_source' => $source,
            'checked_as' => $targetUser,
            'mode' => $mode,
            'form' => $form,
            'response' => $response,
            'match' => $match,
            'skip' => $skip,
            'aliases' => $aliases,
            'redirect' => $redirect,
            'endpoint' => [
                'key_set' => $endpointKey !== '',
                'require_key' => $endpointRequireKey,
                'max_body_bytes' => $config->int('endpoint.max_body_bytes', 65536),
                'max_fields' => $config->int('endpoint.max_fields', 100),
                'rate_limit' => [
                    'enabled' => $config->bool('endpoint.rate_limit.enabled', true),
                    'max' => $config->int('endpoint.rate_limit.max', 30),
                    'window' => $config->int('endpoint.rate_limit.window', 60),
                ],
            ],
            'ip' => [
                'trusted_proxies' => ClientIp::trustedProxies($config),
            ],
            'waf' => [
                'enabled' => $wafEnabled,
                'mode' => $wafMode,
                'response' => $wafResponse,
                'block_status' => $config->int('waf.block_status', 403),
                'max_body_bytes' => $config->int('waf.max_body_bytes', 1048576),
            ],
            'checks' => $checks,
            'language' => $policy->toArray() + ['warnings' => $policy->warnings],
            'paths' => $paths,
            'warnings' => $warnings,
            'notices' => $notices,
            'errors' => [],
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function checks(Config $config, LanguagePolicy $policy): array
    {
        $checks = [];

        $add = static function (string $name, bool $enabled, mixed $fields = null) use (&$checks): void {
            /** @var array<string, mixed> $entry */
            $entry = ['name' => $name, 'enabled' => $enabled];
            if ($fields !== null) {
                $entry = array_replace($entry, ['fields' => $fields]);
            }
            $checks[] = $entry;
        };

        $add('honeypot', $config->bool('honeypot.enabled', true), [
            'fields' => self::stringList($config->get('honeypot.fields', [])),
            'traps' => self::stringList($config->get('honeypot.traps', [])),
        ]);
        $add(
            'dynamic_honeypot',
            $config->bool('behavioral.honeypot.dynamic', true) && (new Honeypot($config))->secret() !== '',
        );
        $add('time_trap', $config->bool('time_trap.enabled', false));
        $add('user_agent', $config->bool('user_agent.enabled', true));
        $add('rate_limit', $config->bool('rate_limit.enabled', true));
        $add('length', $config->bool('length.enabled', true), FieldFilter::forCheck($config, 'length')->toArray());
        $add('sql_injection', $config->bool('sql_injection.enabled', true));
        $add('xss', $config->bool('xss.enabled', true));
        $add('links', $config->bool('links.enabled', true), FieldFilter::forCheck($config, 'links')->toArray());
        $add(
            'keywords',
            $config->bool('keywords.enabled', true),
            FieldFilter::forCheck($config, 'keywords', 'keywords.scan_fields')->toArray(),
        );
        $add('email', $config->bool('email.enabled', true), [
            'fields' => self::stringList($config->get('email.fields', [])),
        ]);
        $add('repetition', $config->bool('repetition.enabled', true), FieldFilter::forCheck($config, 'repetition')->toArray());
        $add('language', $policy->enabled, [
            'fields' => array_keys($policy->fields),
            'mixed_script' => $policy->mixedScript,
            'excluded' => $policy->excluded,
        ]);
        $add('autoban', $config->bool('autoban.enabled', false));
        $add('abuseipdb', $config->bool('abuseipdb.enabled', false));
        $add('dnsbl', $config->bool('dnsbl.enabled', false));
        $add('spf', $config->bool('spf.enabled', false), [
            'fields' => self::stringList($config->get('spf.fields', [])),
        ]);
        $add('dmarc', $config->bool('dmarc.enabled', false), [
            'fields' => self::stringList($config->get('dmarc.fields', [])),
        ]);
        $add('bayes', $config->bool('bayes.enabled', false));
        $add('js_challenge', $config->bool('behavioral.js_challenge.enabled', false));

        return $checks;
    }

    /**
     * @param  list<string>               $warnings
     * @return list<array<string, mixed>>
     */
    private function paths(Config $config, string $canonical, ?string $user, array &$warnings): array
    {
        $entries = [];

        $storage = PathAccess::check('storage', $config->storagePath(), 'dir', $user);
        $entries[] = ['enabled' => true] + $storage;
        if (!$storage['ok']) {
            $warnings[] = \sprintf('storage path is not accessible: %s (%s)', $storage['path'], $storage['message']);
        }

        $logPath = $config->string('log.path');
        if ($config->bool('log.enabled', false) && $logPath !== '') {
            $log = PathAccess::check('log', $logPath, 'file', $user);
            $entries[] = ['enabled' => true] + $log;
            if (!$log['ok']) {
                $warnings[] = \sprintf('log path is not accessible: %s (%s)', $log['path'], $log['message']);
            }
        } else {
            $entries[] = self::disabledPath('log', $logPath, 'file');
        }

        $cacheDriver = strtolower($config->string('cache.driver', 'file'));
        $cachePath = $config->cachePath();
        if ($cacheDriver === 'file') {
            $cache = PathAccess::check('cache', $cachePath, 'dir', $user);
            $entries[] = ['enabled' => true] + $cache;
            if (!$cache['ok']) {
                $warnings[] = \sprintf('cache path is not accessible: %s (%s)', $cache['path'], $cache['message']);
            }
        } else {
            $entries[] = self::disabledPath('cache', $cachePath, 'dir', 'driver: ' . $cacheDriver);
        }

        $fail2banPath = $config->fail2banLogPath();
        if ($config->bool('fail2ban.enabled', false)) {
            $fail2ban = PathAccess::check('fail2ban', $fail2banPath, 'file', $user);
            $entries[] = ['enabled' => true] + $fail2ban;
            if (!$fail2ban['ok']) {
                $warnings[] = \sprintf('fail2ban log path is not accessible: %s (%s)', $fail2ban['path'], $fail2ban['message']);
            }
        } else {
            $entries[] = self::disabledPath('fail2ban', $fail2banPath, 'file');
        }

        $rejectedPath = RejectedStore::directoryFor($config, $canonical);
        if ($config->bool('rejected.enabled', true)) {
            $rejected = PathAccess::check('rejected', $rejectedPath, 'dir', $user);
            $entries[] = ['enabled' => true] + $rejected;
            if (!$rejected['ok']) {
                $warnings[] = \sprintf('rejected registry path is not accessible: %s (%s)', $rejected['path'], $rejected['message']);
            }
        } else {
            $entries[] = self::disabledPath('rejected', $rejectedPath, 'dir');
        }

        return $entries;
    }

    /**
     * @return array<string, mixed>
     */
    private static function disabledPath(string $kind, string $path, string $type, string $reason = 'disabled in configuration'): array
    {
        return [
            'kind' => $kind,
            'enabled' => false,
            'path' => $path,
            'type' => $type,
            'exists' => $type === 'file' ? is_file($path) : is_dir($path),
            'ok' => true,
            'message' => $reason,
        ];
    }

    /**
     * @param  list<string>              $warnings
     * @return array<string, mixed>|null
     */
    private static function redirectReport(mixed $raw, array &$warnings): ?array
    {
        if (!\is_array($raw)) {
            $warnings[] = 'response is "redirect" but the redirect section is missing or not an array; the guard falls back to the HTML page';

            return null;
        }

        /** @var mixed $locationValue */
        $locationValue = $raw['location'] ?? null;
        $location = \is_string($locationValue) ? trim($locationValue) : '';
        $localLocation = $location !== '' && str_starts_with($location, '/') && !str_starts_with($location, '//');

        if (!$localLocation) {
            $warnings[] = \sprintf(
                'redirect.location must be a local path starting with "/" (got %s); the guard falls back to the HTML page',
                self::describe($raw['location'] ?? null),
            );
        }

        /** @var mixed $status */
        $status = $raw['status'] ?? 303;
        if (!\is_int($status) || $status < 300 || $status > 399) {
            $warnings[] = \sprintf('redirect.status must be an integer between 300 and 399 (got %s); using 303', self::describe($status));
            $status = 303;
        }

        /** @var mixed $flag */
        $flag = $raw['flag'] ?? '';
        if (!\is_string($flag)) {
            $warnings[] = \sprintf('redirect.flag must be a string (got %s); ignored', self::describe($flag));
            $flag = '';
        }

        if (!$localLocation) {
            return null;
        }

        return ['location' => $location, 'status' => $status, 'flag' => trim($flag)];
    }

    /**
     * @param array<string, mixed> $values
     * @param array<string, mixed> $node
     * @param array<string, mixed> $root
     * @param list<string>         $warnings
     */
    private static function checkUnknownKeys(array $values, array $node, array $root, string $prefix, array &$warnings): void
    {
        /** @var mixed $value */
        foreach ($values as $key => $value) {
            $path = $prefix === '' ? $key : $prefix . '.' . $key;

            if ($key === 'auto' && $prefix === '') {
                continue;
            }

            if (!\array_key_exists($key, $node)) {
                $warnings[] = 'unknown config key: ' . $path;
                continue;
            }

            if ($key === 'forms' && $prefix === '' && \is_array($value)) {
                /** @var mixed $override */
                foreach ($value as $formId => $override) {
                    if (!\is_array($override)) {
                        $warnings[] = \sprintf('unknown config key: forms.%s (expected an array of overrides)', $formId);
                        continue;
                    }

                    self::checkUnknownKeys(self::stringKeyed($override), $root, $root, 'forms.' . $formId, $warnings);
                }
                continue;
            }

            /** @var mixed $schema */
            $schema = $node[$key];

            if (
                \is_array($value)
                && \is_array($schema)
                && $schema !== []
                && !array_is_list($schema)
                && !array_is_list($value)
            ) {
                self::checkUnknownKeys(self::stringKeyed($value), self::stringKeyed($schema), $root, $path, $warnings);
            }
        }
    }

    /**
     * @param list<string> $warnings
     */
    private static function checkValueTypes(Config $config, array &$warnings): void
    {
        $intRanges = [
            'thresholds.suspicious' => [0, 100],
            'thresholds.spam' => [0, 100],
            'rate_limit.max' => [1, 1_000_000],
            'rate_limit.window' => [1, 31_536_000],
            'links.max' => [0, 1000],
            'length.max' => [1, 1_000_000],
            'length.hard_max' => [1, 10_000_000],
            'keywords.per_hit' => [1, 100],
            'keywords.max_score' => [1, 100],
            'repetition.score' => [1, 100],
            'repetition.max_score' => [1, 100],
            'waf.block_status' => [100, 599],
            'waf.max_body_bytes' => [0, PHP_INT_MAX],
            'autoban.threshold' => [1, 100_000],
            'autoban.window' => [1, 31_536_000],
            'autoban.ttl' => [1, 31_536_000],
            'fail2ban.min_score' => [0, 100],
            'endpoint.max_body_bytes' => [1024, 10_485_760],
            'endpoint.max_fields' => [1, 1000],
            'endpoint.rate_limit.max' => [1, 100_000],
            'endpoint.rate_limit.window' => [1, 86_400],
        ];

        foreach ($intRanges as $path => [$min, $max]) {
            $value = $config->get($path);

            if (!\is_int($value)) {
                $warnings[] = \sprintf('%s must be an integer, %s given', $path, self::describe($value));
                continue;
            }

            if ($value < $min || $value > $max) {
                $warnings[] = \sprintf('%s must be between %d and %d, %d given', $path, $min, $max, $value);
            }
        }

        if ($config->int('thresholds.suspicious', 30) > $config->int('thresholds.spam', 60)) {
            $warnings[] = 'thresholds.suspicious is above thresholds.spam; nothing would ever be suspicious';
        }

        if ($config->int('length.hard_max', 20000) < $config->int('length.max', 5000)) {
            $warnings[] = 'length.hard_max is below length.max';
        }

        if ($config->bool('time_trap.enabled', false) && mb_strlen($config->string('time_trap.secret')) < 16) {
            $warnings[] = 'time_trap.enabled is true but time_trap.secret is shorter than 16 characters (the check errors and fails open)';
        }
    }

    /**
     * @param  mixed        $value
     * @param  list<string> $warnings
     * @return list<string>
     */
    private static function regexList(mixed $value, string $key, array &$warnings): array
    {
        if (!\is_array($value)) {
            if ($value !== null) {
                $warnings[] = \sprintf('%s must be a list of regular expressions, %s given', $key, self::describe($value));
            }

            return [];
        }

        $result = [];

        /** @var mixed $pattern */
        foreach ($value as $pattern) {
            if (!\is_string($pattern) || trim($pattern) === '') {
                $warnings[] = \sprintf('%s entries must be non-empty regular expressions, %s ignored', $key, self::describe($pattern));
                continue;
            }

            if (!self::isValidRegex($pattern)) {
                $warnings[] = \sprintf('%s contains an invalid regular expression: %s', $key, $pattern);
                continue;
            }

            $result[] = $pattern;
        }

        return $result;
    }

    private static function isValidRegex(string $pattern): bool
    {
        if ($pattern === '') {
            return false;
        }

        return @preg_match($pattern, '') !== false;
    }

    /**
     * @param array<string, mixed> $raw
     */
    private static function isSiteConfig(array $raw): bool
    {
        foreach (['config', 'mode', 'site', 'aliases', 'hosts', 'match', 'skip', 'form', 'response'] as $key) {
            if (\array_key_exists($key, $raw)) {
                return true;
            }
        }

        return false;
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
            if (\is_string($item) && trim($item) !== '') {
                $result[] = $item;
            }
        }

        return $result;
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

    /**
     * @param array<string, mixed> $report
     */
    private function render(array $report): void
    {
        /** @var string $file */
        $file = $report['config_file'];
        /** @var string $source */
        $source = $report['config_source'];
        /** @var string $canonical */
        $canonical = $report['site'];
        /** @var list<string> $match */
        $match = $report['match'];
        /** @var list<string> $skip */
        $skip = $report['skip'];
        /** @var list<string> $aliases */
        $aliases = $report['aliases'];
        /** @var list<array<string, mixed>> $checks */
        $checks = $report['checks'];
        /** @var list<array<string, mixed>> $paths */
        $paths = $report['paths'];
        /** @var list<string> $warnings */
        $warnings = $report['warnings'];
        /** @var array<string, mixed> $waf */
        $waf = $report['waf'];
        /** @var array<string, mixed> $language */
        $language = $report['language'];

        $lines = [];
        $lines[] = 'PHP Form Spam Checker doctor';
        $lines[] = \sprintf('config:   %s (%s)', $file, $source);
        $lines[] = \sprintf('site:     %s', $canonical);

        if ($report['mode'] !== null) {
            $lines[] = \sprintf(
                'mode:     %s   form: %s   response: %s',
                self::text($report['mode']),
                self::text($report['form']),
                self::text($report['response']),
            );
        } else {
            $lines[] = 'mode:     (pipeline configuration, no guard wrapper)';
        }

        $lines[] = 'match:    ' . ($match === [] ? '(any POST)' : implode(', ', $match));
        $lines[] = 'skip:     ' . ($skip === [] ? '(none)' : implode(', ', $skip));

        if ($aliases !== []) {
            $lines[] = 'aliases:  ' . implode(', ', $aliases);
        }

        $lines[] = \sprintf(
            'waf:      %s, mode %s, response %s, block_status %d, max_body_bytes %d',
            $waf['enabled'] === true ? 'enabled' : 'disabled',
            self::text($waf['mode'] ?? 'off'),
            self::text($waf['response'] ?? 'auto'),
            self::intOf($waf['block_status'] ?? null, 403),
            self::intOf($waf['max_body_bytes'] ?? null, 1048576),
        );

        /** @var mixed $endpointData */
        $endpointData = $report['endpoint'] ?? null;
        if (\is_array($endpointData)) {
            $endpointInfo = $endpointData;
            /** @var mixed $rateData */
            $rateData = $endpointInfo['rate_limit'] ?? null;
            $rate = \is_array($rateData) ? $rateData : [];
            $lines[] = \sprintf(
                'endpoint: key %s, require_key %s, max_body_bytes %d, max_fields %d, rate_limit %s %d/%d s',
                ($endpointInfo['key_set'] ?? false) === true ? 'set' : 'missing',
                ($endpointInfo['require_key'] ?? true) === true ? 'yes' : 'no',
                self::intOf($endpointInfo['max_body_bytes'] ?? null, 65536),
                self::intOf($endpointInfo['max_fields'] ?? null, 100),
                ($rate['enabled'] ?? true) === true ? 'on' : 'off',
                self::intOf($rate['max'] ?? null, 30),
                self::intOf($rate['window'] ?? null, 60),
            );
        }

        if (\is_array($report['ip'] ?? null)) {
            $proxies = self::stringList($report['ip']['trusted_proxies'] ?? []);
            $lines[] = 'ip:       trusted_proxies ' . ($proxies === [] ? '(none — proxy headers ignored)' : implode(', ', $proxies));
        }

        if (\is_array($report['redirect'])) {
            $redirect = $report['redirect'];
            $flag = self::text($redirect['flag'] ?? '');
            $lines[] = \sprintf(
                'redirect: %s -> status %d%s',
                self::text($redirect['location'] ?? ''),
                self::intOf($redirect['status'] ?? null, 303),
                $flag !== '' ? ' (flag ' . $flag . ')' : '',
            );
        }

        $lines[] = 'checks:';
        foreach ($checks as $check) {
            $line = \sprintf(
                '  [%s] %-16s',
                ($check['enabled'] ?? false) === true ? 'x' : ' ',
                self::text($check['name'] ?? ''),
            );

            /** @var mixed $fields */
            $fields = $check['fields'] ?? null;
            if (\is_array($fields)) {
                $parts = [];
                foreach (['include', 'exclude', 'fields', 'traps'] as $key) {
                    /** @var mixed $list */
                    $list = $fields[$key] ?? null;
                    if (\is_array($list) && $list !== []) {
                        $parts[] = $key . '=' . implode(',', self::stringList($list));
                    }
                }
                if ($parts !== []) {
                    $line .= implode(' ', $parts);
                }
            }

            $lines[] = rtrim($line);
        }

        $lines[] = 'language: ' . ($language['enabled'] === true ? 'enabled' : 'disabled')
            . \sprintf(' (fields from %s)', self::text($language['fields_source'] ?? 'list'));

        if (\is_array($language['fields'] ?? null)) {
            /** @var mixed $entry */
            foreach ($language['fields'] as $entry) {
                $rule = \is_array($entry) ? $entry : [];

                $lines[] = \sprintf(
                    '  field %-12s require_cyrillic=%s min_letters=%d missing_score=%d min_cyrillic_ratio=%s',
                    self::text($rule['field'] ?? ''),
                    ($rule['require_cyrillic'] ?? false) === true ? 'yes' : 'no',
                    self::intOf($rule['min_letters'] ?? null, 2),
                    self::intOf($rule['missing_score'] ?? null, 40),
                    self::ratioText($rule['min_cyrillic_ratio'] ?? null),
                );
            }
        }

        /** @var mixed $mixedData */
        $mixedData = $language['mixed_script'] ?? null;
        if (\is_array($mixedData)) {
            $mixed = $mixedData;
            $mixedFields = self::stringList($mixed['fields'] ?? []);
            $mixedExclude = self::stringList($mixed['exclude'] ?? []);
            $lines[] = \sprintf(
                '  mixed_script enabled=%s fields=%s exclude=%s',
                ($mixed['enabled'] ?? true) === true ? 'yes' : 'no',
                $mixedFields === [] ? '(all)' : implode(',', $mixedFields),
                $mixedExclude === [] ? '(none)' : implode(',', $mixedExclude),
            );
        }

        if (\is_array($language['excluded'] ?? null) && $language['excluded'] !== []) {
            $lines[] = '  excluded=' . implode(',', self::stringList($language['excluded']));
        }

        $lines[] = 'paths:';
        foreach ($paths as $path) {
            $enabled = ($path['enabled'] ?? true) === true;
            $status = $enabled ? (($path['ok'] ?? false) === true ? 'OK ' : 'ERR') : '---';

            $details = [];
            if ($enabled) {
                $details[] = ($path['exists'] ?? false) === true ? 'exists' : 'missing';
                $details[] = self::text($path['owner'] ?? '') . ':' . self::text($path['group'] ?? '');
                $details[] = self::text($path['mode'] ?? '');
                $message = self::text($path['message'] ?? '');
                if ($message !== '') {
                    $details[] = $message;
                }
            } else {
                $details[] = self::text($path['message'] ?? 'disabled');
            }

            $lines[] = \sprintf(
                '  %-9s %s  %s  (%s)',
                self::text($path['kind'] ?? ''),
                $status,
                self::text($path['path'] ?? ''),
                implode(', ', $details),
            );
        }

        if ($warnings !== []) {
            $lines[] = 'warnings:';
            foreach ($warnings as $warning) {
                $lines[] = '  - ' . $warning;
            }
        }

        $notices = \is_array($report['notices'] ?? null) ? self::stringList($report['notices']) : [];

        if ($notices !== []) {
            $lines[] = 'notes:';
            foreach ($notices as $notice) {
                $lines[] = '  - ' . $notice;
            }
        }

        $lines[] = $warnings === []
            ? 'result: OK'
            : \sprintf('result: %d warning(s)', \count($warnings));

        ($this->out)(implode(PHP_EOL, $lines) . PHP_EOL);
    }

    private static function text(mixed $value): string
    {
        return match (true) {
            \is_string($value) => $value,
            \is_int($value), \is_float($value) => (string) $value,
            default => '',
        };
    }

    private static function intOf(mixed $value, int $default): int
    {
        return \is_int($value) ? $value : $default;
    }

    private static function ratioText(mixed $value): string
    {
        if (\is_float($value) || \is_int($value)) {
            return \sprintf('%g', $value);
        }

        return '-';
    }
    /**
     * @param array<string, mixed> $payload
     */
    private function emitJson(array $payload): void
    {
        $encoded = json_encode(
            $payload,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE,
        );

        if ($encoded === false) {
            $encoded = '{"error":"result encoding failed"}';
        }

        ($this->out)($encoded . PHP_EOL);
    }

    /**
     * @param  list<string>               $args
     * @return array<string, string|bool>
     */
    private function parse(array $args): array
    {
        $options = [];

        foreach ($args as $arg) {
            if ($arg === '--help' || $arg === '-h') {
                $options['help'] = true;
                continue;
            }

            if (str_starts_with($arg, '--')) {
                $equals = strpos($arg, '=');

                if ($equals === false) {
                    $name = substr($arg, 2);

                    if (!\in_array($name, self::FLAGS, true)) {
                        throw new InvalidArgumentException(\sprintf('option "--%s" requires a value (--name=value)', $name));
                    }

                    $options[$name] = true;
                    continue;
                }

                $name = substr($arg, 2, $equals - 2);

                if (!\in_array($name, self::VALUE_OPTIONS, true)) {
                    throw new InvalidArgumentException(\sprintf('unknown option "--%s"', $name));
                }

                $options[$name] = substr($arg, $equals + 1);
                continue;
            }

            throw new InvalidArgumentException(\sprintf('unexpected argument "%s"', $arg));
        }

        return $options;
    }

    /**
     * @param array<string, string|bool> $options
     */
    private function optionString(array $options, string $name): string
    {
        $value = $options[$name] ?? '';

        return \is_string($value) ? trim($value) : '';
    }

    public static function usage(): string
    {
        return <<<'TXT'
Usage: php bin/spam-doctor [options]

Checks the configuration and the integration without real traffic: the selected
config file (aliases included), mode / form / response / match / skip, enabled
checks with their fields, the effective language filter, and access to the
storage, log, cache, fail2ban and rejected paths.

Options:
  --config=PATH   inspect this file (site config or plain pipeline config)
  --site=HOST     host to resolve in the config directory (aliases included)
  --dir=DIR       config/sites directory (default: the library's config/sites)
  --user=USER     check file access as this unix user (POSIX only)
  --json          machine-readable output
  --help          this text

Exit codes: 0 OK; 1 warning or configuration problem; 2 fatal error.

TXT;
    }
}
