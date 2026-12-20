<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Cli\DoctorCommand;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use JsonException;
use ReflectionMethod;

/**
 * bin/spam-doctor: config lookup, warnings, language filter, paths, JSON and
 * exit codes.
 */
final class DoctorCommandTest extends TempDirTestCase
{
    /**
     * @param  list<string>                        $args
     * @return array{0: int, 1: string, 2: string}
     */
    private function doctor(array $args): array
    {
        $out = '';
        $err = '';
        $command = new DoctorCommand(
            static function (string $text) use (&$out): void {
                $out .= $text;
            },
            static function (string $text) use (&$err): void {
                $err .= $text;
            },
        );

        $code = $command->run(['spam-doctor', ...$args]);

        return [$code, $out, $err];
    }

    /**
     * @return array<string, mixed>
     */
    private function decode(string $json): array
    {
        try {
            $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            self::fail('Output is not JSON: ' . $exception->getMessage() . "\n" . $json);
        }

        self::assertIsArray($data);

        /** @var array<string, mixed> $data */
        return $data;
    }

    /**
     * @param array<string, mixed> $config
     */
    private function writeConfig(string $dir, string $file, array $config): string
    {
        $path = $dir . '/' . $file;
        file_put_contents($path, "<?php return " . var_export($config, true) . ";\n");

        return $path;
    }

    /**
     * @return array<string, mixed>
     */
    private function siteConfig(string $dir): array
    {
        return [
            'site' => 'example.ru',
            'aliases' => ['www.example.ru'],
            'mode' => 'enforce',
            'form' => 'feedback',
            'response' => 'auto',
            'match' => ['#^/feedback\.php(?:\?|$)#'],
            'skip' => ['#^/admin#'],
            'config' => [
                'storage' => ['driver' => 'file', 'path' => $dir . '/var/sites/example.ru'],
                'log' => ['enabled' => true, 'path' => $dir . '/var/log/example.ru.jsonl'],
                'cache' => ['driver' => 'file', 'path' => $dir . '/var/sites/example.ru/cache'],
                'rejected' => ['enabled' => true, 'path' => $dir . '/var/rejected/example.ru'],
                'language' => [
                    'enabled' => true,
                    'fields' => [
                        'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
                        'message' => [
                            'require_cyrillic' => true,
                            'min_letters' => 10,
                            'missing_score' => 40,
                            'min_cyrillic_ratio' => 0.15,
                        ],
                    ],
                    'exclude' => ['email', 'phone', 'topic', 'page_url'],
                    'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
                ],
            ],
        ];
    }

    public function testAliasLookupAndJsonReport(): void
    {
        $dir = $this->tempDir();
        $this->writeConfig($dir, 'example.php', $this->siteConfig($dir));

        [$code, $out, $err] = $this->doctor(['--site=www.example.ru', '--dir=' . $dir, '--json']);

        self::assertSame(0, $code, $err . $out);
        $data = $this->decode($out);

        self::assertTrue($data['ok']);
        self::assertSame('alias', $data['config_source']);
        self::assertSame('example.ru', $data['site']);
        self::assertSame('enforce', $data['mode']);
        self::assertSame('feedback', $data['form']);
        self::assertSame('auto', $data['response']);
        self::assertSame(['#^/feedback\.php(?:\?|$)#'], $data['match']);
        self::assertSame(['#^/admin#'], $data['skip']);
        self::assertSame(['www.example.ru'], $data['aliases']);
        self::assertStringEndsWith('/example.php', str_replace('\\', '/', (string) $data['config_file']));

        $checks = [];
        foreach ($data['checks'] as $check) {
            self::assertIsArray($check);
            $checks[$check['name']] = $check;
        }
        self::assertTrue($checks['honeypot']['enabled']);
        self::assertFalse($checks['time_trap']['enabled']);
        self::assertTrue($checks['language']['enabled']);
        self::assertSame(['name', 'message'], $checks['language']['fields']['fields']);
        self::assertSame(
            ['enabled' => true, 'fields' => ['name', 'message'], 'exclude' => []],
            $checks['language']['fields']['mixed_script'],
        );

        self::assertSame('map', $data['language']['fields_source']);
        self::assertCount(2, $data['language']['fields']);
        self::assertSame('name', $data['language']['fields'][0]['field']);
        self::assertSame(60, $data['language']['fields'][0]['missing_score']);
        self::assertSame(0.15, $data['language']['fields'][1]['min_cyrillic_ratio']);
        self::assertContains('pageurl', $data['language']['excluded']);

        $paths = [];
        foreach ($data['paths'] as $path) {
            self::assertIsArray($path);
            $paths[$path['kind']] = $path;
        }
        self::assertTrue($paths['storage']['ok']);
        self::assertTrue($paths['log']['ok']);
        self::assertTrue($paths['cache']['ok']);
        self::assertTrue($paths['rejected']['ok']);
        self::assertFalse($paths['fail2ban']['enabled']);
        self::assertSame(str_replace('\\', '/', $dir . '/var/sites/example.ru'), str_replace('\\', '/', $paths['storage']['path']));
        self::assertSame(str_replace('\\', '/', $dir . '/var/rejected/example.ru'), str_replace('\\', '/', $paths['rejected']['path']));
        self::assertSame('', implode('', $data['warnings']));
    }

    public function testHumanOutput(): void
    {
        $dir = $this->tempDir();
        $this->writeConfig($dir, 'example.php', $this->siteConfig($dir));

        [$code, $out, $err] = $this->doctor(['--site=example.ru', '--dir=' . $dir]);

        self::assertSame(0, $code, $err);
        self::assertStringContainsString('mode:     enforce   form: feedback   response: auto', $out);
        self::assertStringContainsString('site:     example.ru', $out);
        self::assertStringContainsString('language: enabled (fields from map)', $out);
        self::assertStringContainsString('field name', $out);
        self::assertStringContainsString('mixed_script enabled=yes fields=name,message', $out);
        self::assertStringContainsString('storage   OK', $out);
        self::assertStringContainsString('fail2ban  ---', $out);
        self::assertStringContainsString('result: OK', $out);
    }

    public function testExplicitConfigFileAndPipelineConfig(): void
    {
        $dir = $this->tempDir();
        $siteFile = $this->writeConfig($dir, 'arbitrary.php', $this->siteConfig($dir));

        [$code, $out] = $this->doctor(['--config=' . $siteFile, '--json']);
        self::assertSame(0, $code);
        $data = $this->decode($out);
        self::assertSame('explicit', $data['config_source']);
        self::assertSame('example.ru', $data['site']);

        $plain = $this->writeConfig($dir, 'pipeline.php', ['links' => ['max' => 1]]);
        [$code2, $out2] = $this->doctor(['--config=' . $plain, '--json']);
        self::assertSame(0, $code2);
        $data2 = $this->decode($out2);
        self::assertNull($data2['mode']);
        self::assertFalse($data2['language']['enabled']);
        self::assertNotEmpty($data2['checks']);
    }

    public function testUnknownKeysAndInvalidValuesAreWarnings(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['bogus_top'] = 1;
        $config['response'] = 'xml';
        $config['config']['links']['typo'] = true;
        $config['config']['thresholds'] = ['suspicious' => 80, 'spam' => 'sixty'];
        $config['config']['rate_limit'] = ['max' => 0];
        $config['config']['waf'] = ['enabled' => true, 'mode' => 'nope'];
        $config['config']['language'] = ['enabled' => true, 'fields' => 'name', 'max_score' => 500];
        $this->writeConfig($dir, 'broken.php', $config);

        [$code, $out, $err] = $this->doctor(['--site=example.ru', '--dir=' . $dir, '--json']);

        self::assertSame(1, $code, $err . $out);
        $data = $this->decode($out);
        self::assertFalse($data['ok']);
        self::assertSame('auto', $data['response']);

        /** @var list<string> $warningList */
        $warningList = $data['warnings'];
        $warnings = implode("\n", $warningList);
        self::assertStringContainsString('unknown config key: bogus_top', $warnings);
        self::assertStringContainsString('unknown config key: links.typo', $warnings);
        self::assertStringContainsString('invalid response "xml"', $warnings);
        self::assertStringContainsString('thresholds.suspicious is above thresholds.spam', $warnings);
        self::assertStringContainsString('thresholds.spam must be an integer', $warnings);
        self::assertStringContainsString('rate_limit.max must be between 1 and 1000000', $warnings);
        self::assertStringContainsString('invalid WAF mode "nope"', $warnings);
        self::assertStringContainsString('language: language.fields must be a list of field names or a map', $warnings);
        self::assertStringContainsString('language: language.max_score must be an integer between 1 and 100', $warnings);
    }

    public function testRedirectResponseIsValidatedAndReported(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['response'] = 'redirect';
        $config['redirect'] = ['location' => '/?invalid=1#feedback', 'status' => 303, 'flag' => 'spam'];
        $this->writeConfig($dir, 'redirect.php', $config);

        [$code, $out] = $this->doctor(['--site=example.ru', '--dir=' . $dir, '--json']);
        self::assertSame(0, $code);
        $data = $this->decode($out);
        self::assertSame('redirect', $data['response']);
        self::assertSame(['location' => '/?invalid=1#feedback', 'status' => 303, 'flag' => 'spam'], $data['redirect']);

        unset($config['redirect']);
        $config['site'] = 'broken.example';
        $this->writeConfig($dir, 'broken.example.php', $config);

        [$code2, $out2] = $this->doctor(['--site=broken.example', '--dir=' . $dir, '--json']);
        self::assertSame(1, $code2);
        $data2 = $this->decode($out2);
        self::assertNull($data2['redirect']);
        /** @var list<string> $warningList2 */
        $warningList2 = $data2['warnings'];
        self::assertStringContainsString(
            'response is "redirect" but the redirect section is missing',
            implode("\n", $warningList2),
        );
    }

    public function testDefaultFallbackProducesWarning(): void
    {
        $dir = $this->tempDir();
        file_put_contents($dir . '/default.php', "<?php return ['site' => 'default', 'mode' => 'off'];\n");
        $this->writeConfig($dir, 'example.php', $this->siteConfig($dir));

        [$code, $out] = $this->doctor(['--site=unknown.example', '--dir=' . $dir, '--json']);

        self::assertSame(1, $code);
        $data = $this->decode($out);
        self::assertSame('default', $data['config_source']);
        self::assertSame('off', $data['mode']);
        /** @var list<string> $warningList */
        $warningList = $data['warnings'];
        self::assertStringContainsString('no config file matches host "unknown.example"', implode("\n", $warningList));
    }

    public function testAccessibilityProblemsAreWarnings(): void
    {
        $dir = $this->tempDir();
        $blocker = $dir . '/blocker';
        file_put_contents($blocker, 'not a directory');

        $config = $this->siteConfig($dir);
        $config['config']['storage'] = ['driver' => 'file', 'path' => $blocker . '/sites'];
        $config['config']['log'] = ['enabled' => true, 'path' => $dir];
        $this->writeConfig($dir, 'paths.php', $config);

        // paths.php has site example.ru: the direct example.ru.php does not exist,
        // so the config is found through the canonical site name.
        [$code, $out] = $this->doctor(['--site=example.ru', '--dir=' . $dir, '--json']);
        self::assertSame(1, $code, $out);
        $data = $this->decode($out);

        $paths = [];
        foreach ($data['paths'] as $path) {
            self::assertIsArray($path);
            $paths[$path['kind']] = $path;
        }
        self::assertFalse($paths['storage']['ok']);
        self::assertStringContainsString('not a directory', $paths['storage']['message']);
        self::assertFalse($paths['log']['ok']);
        self::assertStringContainsString('is a directory, expected a file', $paths['log']['message']);

        /** @var list<string> $warningList */
        $warningList = $data['warnings'];
        $warnings = implode("\n", $warningList);
        self::assertStringContainsString('storage path is not accessible', $warnings);
        self::assertStringContainsString('log path is not accessible', $warnings);
    }

    public function testUserOption(): void
    {
        $dir = $this->tempDir();
        $file = $this->writeConfig($dir, 'example.ru.php', $this->siteConfig($dir));

        if (\function_exists('posix_getpwnam')) {
            // No --json here: a fatal error is then reported on STDERR.
            [$code, $out, $err] = $this->doctor(['--config=' . $file, '--user=no-such-user-' . bin2hex(random_bytes(4))]);
            self::assertSame(2, $code);
            self::assertStringContainsString('unknown user', $err);

            $current = posix_getpwuid(posix_geteuid());
            if (\is_array($current) && \is_string($current['name'] ?? null)) {
                [$code2, $out2] = $this->doctor(['--config=' . $file, '--json', '--user=' . $current['name']]);
                self::assertContains($code2, [0, 1], $out2);
                $data2 = $this->decode($out2);
                self::assertSame($current['name'], $data2['checked_as']);
            }
        } else {
            [$code, $out] = $this->doctor(['--config=' . $file, '--json', '--user=someone']);
            self::assertSame(1, $code);
            $data = $this->decode($out);
            /** @var list<string> $warningList */
            $warningList = $data['warnings'];
            self::assertStringContainsString('--user is ignored', implode("\n", $warningList));
            self::assertNull($data['checked_as']);
        }
    }

    public function testFatalErrors(): void
    {
        $dir = $this->tempDir();

        [$code, $out, $err] = $this->doctor(['--config=' . $dir . '/missing.php', '--json']);
        self::assertSame(2, $code);
        $data = $this->decode($out);
        self::assertFalse($data['ok']);
        self::assertSame(2, $data['exit_code']);
        /** @var list<string> $errors */
        $errors = $data['errors'];
        self::assertStringContainsString('config file not found', implode("\n", $errors));

        file_put_contents($dir . '/scalar.php', "<?php return 'nope';\n");
        [$code2, , $err2] = $this->doctor(['--config=' . $dir . '/scalar.php']);
        self::assertSame(2, $code2);
        self::assertStringContainsString('must return an array', $err2);

        file_put_contents($dir . '/broken.php', "<?php return [;\n");
        [$code3, , $err3] = $this->doctor(['--config=' . $dir . '/broken.php']);
        self::assertSame(2, $code3);
        self::assertNotSame('', trim($err3));

        [$code4] = $this->doctor(['--site=example.ru', '--dir=' . $dir]);
        self::assertSame(2, $code4, 'no config and no default.php');

        [$code5, , $err5] = $this->doctor(['--nope=1']);
        self::assertSame(2, $code5);
        self::assertStringContainsString('Usage: php bin/spam-doctor', $err5);

        [$code6] = $this->doctor(['positional']);
        self::assertSame(2, $code6);

        [$code7, , $err7] = $this->doctor(['--help']);
        self::assertSame(0, $code7);
        self::assertStringContainsString('Usage: php bin/spam-doctor', $err7);
    }

    public function testDefaultOutputClosuresExist(): void
    {
        $out = new ReflectionMethod(DoctorCommand::class, 'writeOut');
        $err = new ReflectionMethod(DoctorCommand::class, 'writeErr');
        $out->invoke(null, '');
        $err->invoke(null, '');

        $command = new DoctorCommand();
        self::assertInstanceOf(DoctorCommand::class, $command);
    }

    public function testOptionWithoutValueIsFatal(): void
    {
        [$code, $out, $err] = $this->doctor(['--config']);
        self::assertSame(2, $code);
        self::assertStringContainsString('requires a value', $err);
        self::assertSame('', trim($out));
    }

    public function testEdgeValueBranchesInDescribeAndLists(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['mode'] = 'bogus';
        $config['waf_response'] = 'bogus';
        $config['response'] = 'redirect';
        $config['redirect'] = ['location' => 'https://evil.example', 'status' => 200, 'flag' => 5];
        $config['match'] = ['#^/ok#', 123, '', '[bad'];
        $config['skip'] = 'not-an-array';
        $config['config']['auto'] = false;
        $config['config']['forms'] = ['broken' => 'not-array', 'good' => ['links' => ['typoform' => 1]]];
        $config['config']['honeypot'] = ['fields' => 'website'];
        $config['config']['spf'] = ['enabled' => false, 'fields' => 5];
        $config['config']['thresholds'] = ['suspicious' => 10, 'spam' => []];
        $config['config']['length'] = ['max' => 200, 'hard_max' => 100];
        $config['config']['time_trap'] = ['enabled' => true, 'secret' => 'short'];
        $config['config']['behavioral'] = ['honeypot' => ['secret' => 'short', 'dynamic' => true]];
        $config['config']['language'] = ['enabled' => true, 'min_letters' => null];
        $this->writeConfig($dir, 'edges.ru.php', $config);

        [$code, $out, $err] = $this->doctor(['--site=edges.ru', '--dir=' . $dir, '--json']);
        self::assertSame(1, $code, $err . $out);
        $data = $this->decode($out);
        self::assertSame('off', $data['mode']);
        self::assertSame('redirect', $data['response']);
        self::assertNull($data['redirect']);

        /** @var list<string> $warningList */
        $warningList = $data['warnings'];
        $warnings = implode("\n", $warningList);
        self::assertStringContainsString('invalid mode "bogus"', $warnings);
        self::assertStringContainsString('invalid waf_response "bogus"', $warnings);
        self::assertStringContainsString('redirect.location must be a local path', $warnings);
        self::assertStringContainsString('redirect.status must be an integer between 300 and 399', $warnings);
        self::assertStringContainsString('redirect.flag must be a string', $warnings);
        self::assertStringContainsString('match entries must be non-empty regular expressions', $warnings);
        self::assertStringContainsString('match contains an invalid regular expression: [bad', $warnings);
        self::assertStringContainsString('skip must be a list of regular expressions', $warnings);
        self::assertStringContainsString('unknown config key: forms.broken', $warnings);
        self::assertStringContainsString('unknown config key: forms.good.links.typoform', $warnings);
        self::assertStringContainsString('thresholds.spam must be an integer, array given', $warnings);
        self::assertStringContainsString('length.hard_max is below length.max', $warnings);
        self::assertStringContainsString('time_trap.enabled is true but time_trap.secret is shorter than 16 characters', $warnings);
        self::assertStringContainsString('behavioral.honeypot.secret is shorter than 32 characters', $warnings);
        self::assertStringContainsString('language: language.min_letters must be an integer >= 1, null given', $warnings);

        [$codeHuman, $outHuman] = $this->doctor(['--site=edges.ru', '--dir=' . $dir]);
        self::assertSame(1, $codeHuman);
        self::assertStringContainsString('warnings:', $outHuman);
        self::assertStringContainsString('result: ' . \count($warningList) . ' warning(s)', $outHuman);
    }

    public function testHumanPipelineAndRedirectRendering(): void
    {
        $dir = $this->tempDir();
        $plain = $this->writeConfig($dir, 'pipeline.php', ['links' => ['max' => 1]]);
        [$code, $out] = $this->doctor(['--config=' . $plain]);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('pipeline configuration, no guard wrapper', $out);

        $config = $this->siteConfig($dir);
        $config['response'] = 'redirect';
        $config['redirect'] = ['location' => '/?invalid=1#feedback', 'status' => 303, 'flag' => 'spam'];
        $this->writeConfig($dir, 'redirect2.ru.php', $config);
        [$code2, $out2] = $this->doctor(['--site=redirect2.ru', '--dir=' . $dir]);
        self::assertSame(0, $code2, $out2);
        self::assertStringContainsString('redirect: /?invalid=1#feedback -> status 303 (flag spam)', $out2);
    }

    public function testPathVariantsCoverEnabledAndDisabledBranches(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['config']['cache'] = ['driver' => 'memory'];
        $config['config']['fail2ban'] = ['enabled' => true, 'log_path' => $dir . '/var/log/example.ru.f2b.log'];
        $config['config']['rejected'] = ['enabled' => false, 'path' => $dir . '/var/rejected/example.ru'];
        $this->writeConfig($dir, 'variants.ru.php', $config);

        [$code, $out] = $this->doctor(['--site=variants.ru', '--dir=' . $dir, '--json']);
        self::assertSame(0, $code, $out);
        $data = $this->decode($out);
        $paths = [];
        foreach ($data['paths'] as $path) {
            self::assertIsArray($path);
            $paths[$path['kind']] = $path;
        }
        self::assertFalse($paths['cache']['enabled']);
        self::assertStringContainsString('driver: memory', $paths['cache']['message']);
        self::assertTrue($paths['fail2ban']['enabled']);
        self::assertTrue($paths['fail2ban']['ok']);
        self::assertFalse($paths['rejected']['enabled']);

        $blocker = $dir . '/blocker';
        file_put_contents($blocker, 'not a directory');
        $broken = $config;
        $broken['site'] = 'brokenpaths.ru';
        $broken['config']['cache'] = ['driver' => 'file', 'path' => $blocker . '/cache'];
        $broken['config']['fail2ban'] = ['enabled' => true, 'log_path' => $blocker . '/f2b.log'];
        $broken['config']['rejected'] = ['enabled' => true, 'path' => $blocker . '/rejected'];
        $this->writeConfig($dir, 'brokenpaths.ru.php', $broken);

        [$code2, $out2] = $this->doctor(['--site=brokenpaths.ru', '--dir=' . $dir, '--json']);
        self::assertSame(1, $code2, $out2);
        $data2 = $this->decode($out2);
        /** @var list<string> $warningList */
        $warningList = $data2['warnings'];
        $warnings = implode("\n", $warningList);
        self::assertStringContainsString('cache path is not accessible', $warnings);
        self::assertStringContainsString('fail2ban log path is not accessible', $warnings);
        self::assertStringContainsString('rejected registry path is not accessible', $warnings);
    }

    public function testCanonicalFallbacksAndMissingConfig(): void
    {
        $dir = $this->tempDir();
        $plain = $this->writeConfig($dir, 'plain.php', ['links' => ['max' => 1]]);
        [$code, $out] = $this->doctor(['--config=' . $plain, '--site=example.ru', '--json']);
        self::assertSame(0, $code, $out);
        $data = $this->decode($out);
        self::assertSame('example.ru', $data['site'], 'site option names the canonical site of a plain config');

        file_put_contents($dir . '/nositename.php', "<?php return ['mode' => 'enforce', 'config' => ['storage' => ['driver' => 'memory'], 'log' => ['enabled' => false]]];\n");
        [$code2, $out2] = $this->doctor(['--site=nositename', '--dir=' . $dir, '--json']);
        self::assertSame(0, $code2, $out2);
        $data2 = $this->decode($out2);
        self::assertSame('nositename', $data2['site'], 'file name becomes the canonical site when `site` is absent');

        $empty = $this->tempDir();
        [$code3, $out3, $err3] = $this->doctor(['--site=nothing.example', '--dir=' . $empty]);
        self::assertSame(2, $code3);
        self::assertStringContainsString('no configuration found', $err3);
        self::assertSame('', trim($out3));
    }

    public function testSecurityWarningsForEndpointAndSecrets(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['site'] = 'security.example';
        $config['config']['endpoint'] = [
            'key' => '',
            'require_key' => true,
        ];
        $config['config']['time_trap'] = ['enabled' => false, 'secret' => '0123456789abcdef'];
        $this->writeConfig($dir, 'security.example.php', $config);

        [$code, $out, $err] = $this->doctor(['--site=security.example', '--dir=' . $dir, '--json']);
        self::assertSame(1, $code, $err . $out);
        $data = $this->decode($out);
        /** @var list<string> $warningList */
        $warningList = $data['warnings'];
        $warnings = implode("\n", $warningList);
        self::assertStringContainsString('endpoint.key is empty while endpoint.require_key is true', $warnings);
        self::assertStringContainsString('time_trap.secret is shorter than 32 characters', $warnings);
        self::assertArrayHasKey('notices', $data);
        /** @var list<string> $noticeList */
        $noticeList = $data['notices'];
        self::assertStringContainsString('ip.trusted_proxies is empty', implode("\n", $noticeList));
        self::assertFalse($data['endpoint']['key_set']);
        self::assertTrue($data['endpoint']['require_key']);
        self::assertSame(65536, $data['endpoint']['max_body_bytes']);
        self::assertSame(100, $data['endpoint']['max_fields']);
        self::assertSame([], $data['ip']['trusted_proxies']);

        [$codeHuman, $outHuman] = $this->doctor(['--site=security.example', '--dir=' . $dir]);
        self::assertSame(1, $codeHuman);
        self::assertStringContainsString('endpoint: key missing, require_key yes', $outHuman);
        self::assertStringContainsString('ip:       trusted_proxies (none', $outHuman);
        self::assertStringContainsString('notes:', $outHuman);
    }

    public function testStrongSecretsAndTrustedProxyProduceNoWarnings(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['site'] = 'strong.example';
        $config['config']['endpoint'] = [
            'key' => str_repeat('k', 64),
            'require_key' => true,
        ];
        $config['config']['time_trap'] = ['enabled' => false, 'secret' => str_repeat('s', 64)];
        $config['config']['ip'] = ['trusted_proxies' => ['127.0.0.1', '10.0.0.0/8']];
        $this->writeConfig($dir, 'strong.example.php', $config);

        [$code, $out, $err] = $this->doctor(['--site=strong.example', '--dir=' . $dir, '--json']);
        self::assertSame(0, $code, $err . $out);
        $data = $this->decode($out);
        self::assertSame([], $data['warnings']);
        self::assertSame([], $data['notices']);
        self::assertTrue($data['endpoint']['key_set']);
        self::assertSame(['127.0.0.1', '10.0.0.0/8'], $data['ip']['trusted_proxies']);
    }

    public function testWeakEndpointKeyAndPlaceholderSecretsAreReported(): void
    {
        $dir = $this->tempDir();
        $config = $this->siteConfig($dir);
        $config['site'] = 'weak.example';
        $config['config']['endpoint'] = ['key' => 'short-key', 'require_key' => true];
        $config['config']['time_trap'] = ['enabled' => false, 'secret' => 'CHANGE-ME-at-least-16-random-characters'];
        $config['config']['ip'] = ['trusted_proxies' => ['10.0.0.0/8']];
        $this->writeConfig($dir, 'weak.example.php', $config);

        [$code, $out] = $this->doctor(['--site=weak.example', '--dir=' . $dir, '--json']);
        self::assertSame(1, $code);
        $data = $this->decode($out);
        /** @var list<string> $warningList */
        $warningList = $data['warnings'];
        $warnings = implode("\n", $warningList);
        self::assertStringContainsString('endpoint.key is shorter than 32 characters', $warnings);
        self::assertStringContainsString('time_trap.secret still contains the example placeholder CHANGE-ME', $warnings);
    }
}
