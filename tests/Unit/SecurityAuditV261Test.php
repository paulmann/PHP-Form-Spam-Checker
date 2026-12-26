<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Cache\Psr16CacheAdapter;
use FormSpamChecker\Check\SqlInjectionCheck;
use FormSpamChecker\Check\XssCheck;
use FormSpamChecker\Config;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Exception\InvalidConfigException;
use FormSpamChecker\Http\CheckEndpoint;
use FormSpamChecker\Integration\ReplayRequest;
use FormSpamChecker\Integration\SiteConfig;
use FormSpamChecker\Support\ClientIp;
use FormSpamChecker\Support\Patterns;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use FormSpamChecker\Tests\Unit\Cache\Fake\FakePsr16Cache;
use FormSpamChecker\Token\FormToken;
use FormSpamChecker\Waf\Rules\XssRule;
use FormSpamChecker\Waf\WafRequest;

/**
 * Regressions for the 2026-12 external audit (H-1..H-6, M-1..M-10, P2/P3).
 */
final class SecurityAuditV261Test extends TempDirTestCase
{
    public function testHostTraversalNeverLeavesTheConfigDirectory(): void
    {
        $dir = sys_get_temp_dir() . '/fsc-host-' . bin2hex(random_bytes(6));
        mkdir($dir, 0775, true);
        file_put_contents($dir . '/default.php', "<?php return ['site' => 'default', 'mode' => 'shadow'];\n");

        try {
            foreach (['../spam-checker.example', '../../uploads/shell', 'a/b', '..', '../integrations/guard'] as $host) {
                $located = SiteConfig::locate($host, $dir);
                self::assertNotNull($located);
                self::assertSame('default', $located['source'], $host);
                self::assertSame(realpath($dir . '/default.php'), realpath($located['file']));
            }
        } finally {
            @unlink($dir . '/default.php');
            @rmdir($dir);
        }
    }

    public function testArrayFieldsAreScannedAndPenalised(): void
    {
        $check = new SqlInjectionCheck(new Config());
        $outcome = $check->check(new RequestData(['message' => ['1 UNION SELECT password FROM users']]));

        self::assertTrue($outcome->isFlagged());

        $request = new RequestData(['name' => ['John']]);
        self::assertTrue($request->hasArrayFields());
        self::assertSame('John', $request->field('name'));
    }

    public function testSecurityChecksIgnoreGlobalFieldsExclude(): void
    {
        $config = new Config(['fields' => ['exclude' => ['website']]]);
        self::assertTrue((new SqlInjectionCheck($config))->check(new RequestData(['website' => '1 UNION SELECT password FROM users']))->isFlagged());
        self::assertTrue((new XssCheck($config))->check(new RequestData(['website' => '<script>alert(1)</script>']))->isFlagged());
    }

    public function testEndpointUsesServerTimeAndTransportIpByDefault(): void
    {
        $endpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => false]],
        ]));

        $response = $endpoint->process([
            'form' => 'contact',
            'fields' => ['message' => 'hello'],
            'context' => ['ip' => '203.0.113.250', 'now' => 1],
        ], ['REMOTE_ADDR' => '203.0.113.10']);

        self::assertSame('contact', $response['form']);

        $secret = str_repeat('a', 32);
        $timeEndpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => false]],
            'time_trap' => ['enabled' => true, 'secret' => $secret, 'min_seconds' => 2],
            'log' => ['enabled' => false],
        ]));
        $token = (new FormToken($secret))->issue('default', time() - 10);
        $timeResponse = $timeEndpoint->process([
            'fields' => ['message' => 'hello', '_fs_ts' => $token],
            'context' => ['now' => time() - 200],
        ], ['REMOTE_ADDR' => '203.0.113.10']);
        self::assertSame('ham', $this->outcome($timeResponse, 'time_trap')['status'] ?? null, 'server time is used, not context.now');

        $ipEndpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'file', 'path' => $this->tempDir() . '/data'],
            'cache' => ['driver' => 'memory'],
            'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => false]],
            'rate_limit' => ['enabled' => true, 'max' => 1, 'window' => 60],
            'log' => ['enabled' => false],
        ]));
        $first = $ipEndpoint->process([
            'fields' => ['message' => 'hello'],
            'context' => ['ip' => '203.0.113.250'],
        ], ['REMOTE_ADDR' => '203.0.113.10']);
        self::assertSame('ham', $this->outcome($first, 'rate_limit')['status'] ?? null);

        $second = $ipEndpoint->process([
            'fields' => ['message' => 'hello'],
            'context' => ['ip' => '203.0.113.251'],
        ], ['REMOTE_ADDR' => '203.0.113.10']);
        self::assertSame('spam', $this->outcome($second, 'rate_limit')['status'] ?? null, 'transport IP is used, not context.ip');
    }

    /**
     * @param  array<string, mixed>      $response
     * @return array<string, mixed>|null
     */
    private function outcome(array $response, string $check): ?array
    {
        $checks = $response['checks'] ?? null;
        if (!\is_array($checks)) {
            return null;
        }

        foreach ($checks as $outcome) {
            if (\is_array($outcome) && ($outcome['check'] ?? null) === $check) {
                /** @var array<string, mixed> $outcome */
                return $outcome;
            }
        }

        return null;
    }

    public function testReplayTargetUsesCanonicalHostNotClientHost(): void
    {
        $record = [
            'request' => [
                'url' => 'https://attacker.example/contact',
                'host' => 'attacker.example',
                'canonical_host' => 'example.ru',
                'uri' => '/contact',
            ],
        ];

        $refusal = ReplayRequest::checkTarget($record, null, false);
        self::assertIsString($refusal);
        self::assertStringContainsString('--allow-host-change', $refusal);
        self::assertNull(ReplayRequest::checkTarget($record, 'https://example.ru/contact', false));
    }

    public function testXffRightmostAndMalformedChain(): void
    {
        $config = new Config([
            'ip' => [
                'trusted_proxies' => ['10.0.0.0/8'],
                'xff_position' => 'rightmost',
            ],
        ]);

        self::assertSame('7.7.7.7', ClientIp::resolve([
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 7.7.7.7',
        ], $config));

        self::assertSame('10.0.0.5', ClientIp::resolve([
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_X_FORWARDED_FOR' => '7.7.7.7, broken',
        ], $config), 'a malformed hop breaks the chain');

        self::assertSame([], ClientIp::trustedProxies(new Config([
            'ip' => ['trusted_proxies' => ['0.0.0.0/0', '::/0', '0.0.0.0']],
        ])));
    }

    public function testReplayDropsCrlfInHeadersAndMultipartType(): void
    {
        $root = sys_get_temp_dir() . '/fsc-replay-' . bin2hex(random_bytes(6));
        mkdir($root, 0775, true);
        $upload = $root . '/f.txt';
        file_put_contents($upload, 'x');
        $config = new Config([
            'storage' => ['driver' => 'file', 'path' => $root . '/sites/example.ru'],
            'log' => ['enabled' => false],
            'rejected' => ['store_files' => true],
        ]);

        try {
            $request = new RequestData(
                fields: ['name' => 'x'],
                ip: '203.0.113.7',
                headers: ['host' => 'example.ru', 'user-agent' => "ua\r\nCookie: sid=1"],
                method: 'POST',
                uri: '/contact',
            );
            $verdict = new \FormSpamChecker\Data\Verdict(\FormSpamChecker\Status::Spam, 100, []);
            $store = new \FormSpamChecker\Integration\RejectedStore($config, 'example.ru');
            $record = \FormSpamChecker\Integration\RejectedStore::capture(
                $request,
                $config,
                $verdict,
                'example.ru',
                'contact',
                \FormSpamChecker\Integration\RejectedStore::REASON_SPAM,
                ['HTTP_HOST' => 'example.ru'],
                ['file' => ['name' => 'x.txt', 'type' => "text/plain\r\nX: y", 'tmp_name' => $upload, 'error' => UPLOAD_ERR_OK, 'size' => 1]],
            );
            self::assertIsArray($record);
            $replay = ReplayRequest::fromRecord($record, null, $store->directory());
            self::assertStringNotContainsString("\r", (string) ($replay->headers['User-Agent'] ?? ''));
            self::assertStringNotContainsString("\n", (string) ($replay->headers['User-Agent'] ?? ''));
            self::assertStringContainsString('Content-Type: application/octet-stream', $replay->body);
            self::assertStringNotContainsString('X: y', $replay->body);
        } finally {
            @unlink($upload);
            @rmdir($root);
        }
    }

    public function testPlaceholderSecretIsRejected(): void
    {
        $this->expectException(InvalidConfigException::class);
        (new Config(['time_trap' => ['secret' => 'CHANGE-ME-at-least-16-random-characters']]))->secret();
    }

    public function testWafDecodesJsonEscapesAndHtmlEntities(): void
    {
        $rule = new XssRule(new Config());
        $request = new WafRequest(
            method: 'POST',
            uri: '/api/lead',
            ip: '203.0.113.7',
            body: '{"comment":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"}',
            contentType: 'application/json',
            contentLength: 55,
            headers: ['host' => 'example.ru', 'content-type' => 'application/json'],
        );

        self::assertNotNull($rule->inspect($request));
    }

    public function testUtf8AndUrlEncodedPayloadsAreCaught(): void
    {
        $config = new Config();
        self::assertTrue((new SqlInjectionCheck($config))->check(new RequestData(['message' => 'UNION%20SELECT%20password%20FROM%20users']))->isFlagged());
        self::assertTrue((new XssCheck($config))->check(new RequestData(['message' => '%3Cscript%3Ealert(1)%3C/script%3E']))->isFlagged());
        self::assertTrue((new XssCheck($config))->check(new RequestData(['message' => "<script>\xFF</script>"]))->isFlagged());
    }

    public function testPsr16AdapterHashesReservedKeys(): void
    {
        $cache = new FakePsr16Cache();
        $adapter = new Psr16CacheAdapter($cache);
        $adapter->set('abuseipdb:203.0.113.7', 'v', 60);

        self::assertSame('v', $adapter->get('abuseipdb:203.0.113.7'));
        self::assertStringNotContainsString(':', (string) array_key_first($cache->values));
    }

    public function testPatternsArePossessive(): void
    {
        foreach (Patterns::xssStrongPatterns() as $pattern) {
            self::assertNotSame(false, @preg_match($pattern, str_repeat('a<svg ', 2000)));
        }
    }
}
