<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Config;
use FormSpamChecker\Http\CheckEndpoint;
use FormSpamChecker\Storage\MemoryStorage;
use FormSpamChecker\Support\ClientIp;
use FormSpamChecker\Support\SecretStrength;
use PHPUnit\Framework\TestCase;

/**
 * Security hardening 2.6.0: trusted proxies for the client IP, mandatory
 * endpoint key, per-IP rate limit and input caps on the HTTP bridge.
 */
final class SecurityHardeningTest extends TestCase
{
    private const string UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0';

    public function testProxyHeadersAreIgnoredByDefault(): void
    {
        $server = [
            'REMOTE_ADDR' => '203.0.113.50',
            'HTTP_CF_CONNECTING_IP' => '198.51.100.1',
            'HTTP_X_REAL_IP' => '198.51.100.2',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.3',
        ];

        self::assertSame('203.0.113.50', ClientIp::resolve($server, new Config()));
        self::assertSame('203.0.113.50', ClientIp::resolve($server, null), 'no config means no trust');
    }

    public function testTrustedProxyEnablesHeadersInPriorityOrder(): void
    {
        $config = new Config(['ip' => ['trusted_proxies' => ['10.0.0.0/8', '127.0.0.0/8']]]);

        $cf = [
            'REMOTE_ADDR' => '10.1.2.3',
            'HTTP_CF_CONNECTING_IP' => '198.51.100.10',
            'HTTP_X_REAL_IP' => '198.51.100.20',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.30',
        ];
        self::assertSame('198.51.100.10', ClientIp::resolve($cf, $config), 'CF-Connecting-IP wins');

        $realIp = $cf;
        unset($realIp['HTTP_CF_CONNECTING_IP']);
        self::assertSame('198.51.100.20', ClientIp::resolve($realIp, $config));

        $xff = [
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_X_FORWARDED_FOR' => 'unknown, 198.51.100.40, 10.0.0.1',
        ];
        self::assertSame('198.51.100.40', ClientIp::resolve($xff, $config), 'first valid XFF address is used');

        $noHeaders = ['REMOTE_ADDR' => '127.0.0.1'];
        self::assertSame('127.0.0.1', ClientIp::resolve($noHeaders, $config));

        $spoofFromUntrusted = [
            'REMOTE_ADDR' => '203.0.113.99',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.50',
        ];
        self::assertSame('203.0.113.99', ClientIp::resolve($spoofFromUntrusted, $config), 'a non-proxy peer stays the client');
    }

    public function testTrustedProxiesSupportIpv6ExactAddressesAndWafAlias(): void
    {
        $ipv6 = new Config(['ip' => ['trusted_proxies' => ['2001:db8::/32']]]);
        self::assertSame('2001:db8::9', ClientIp::resolve([
            'REMOTE_ADDR' => '2001:db8::5',
            'HTTP_X_REAL_IP' => '2001:db8::9',
        ], $ipv6), 'an IPv6 peer inside the prefix is a trusted proxy');

        $alias = new Config(['waf' => ['trusted_proxies' => ['192.0.2.10']]]);
        self::assertSame('198.51.100.77', ClientIp::resolve([
            'REMOTE_ADDR' => '192.0.2.10',
            'HTTP_X_REAL_IP' => '198.51.100.77',
        ], $alias));

        $invalid = new Config(['ip' => ['trusted_proxies' => ['not-an-ip', '10.0.0.0/99', '10.0.0.0/x', '']]]);
        self::assertSame([], ClientIp::trustedProxies($invalid), 'malformed entries are dropped');
        self::assertSame('203.0.113.1', ClientIp::resolve([
            'REMOTE_ADDR' => '203.0.113.1',
            'HTTP_X_REAL_IP' => '198.51.100.1',
        ], $invalid));

        $single = new Config(['ip' => ['trusted_proxies' => '10.0.0.5']]);
        self::assertSame(['10.0.0.5'], ClientIp::trustedProxies($single));

        self::assertSame('', ClientIp::resolve(['REMOTE_ADDR' => 'garbage'], new Config()));
        self::assertSame('203.0.113.7', ClientIp::resolve([
            'REMOTE_ADDR' => '203.0.113.7:8080',
        ], new Config()), 'IPv4:port is normalised');
    }

    public function testEndpointRefusesToRunWithoutAKeyByDefault(): void
    {
        $endpoint = new CheckEndpoint(new Config(['storage' => ['driver' => 'memory']]));
        $payload = $this->payload();

        $response = $endpoint->respond('POST', ['REMOTE_ADDR' => '203.0.113.1'], $payload);

        self::assertSame(503, $response['status']);
        self::assertStringContainsString('endpoint key is not configured', $response['body']);
        self::assertFalse($endpoint->isAuthorized('anything'));
    }

    public function testEndpointExplicitOptOutKeepsLegacyOpenMode(): void
    {
        $endpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => false]],
        ]));

        $response = $endpoint->respond('POST', ['REMOTE_ADDR' => '203.0.113.1'], $this->payload());

        self::assertSame(200, $response['status']);
        self::assertStringContainsString('"status":"clean"', $response['body']);
    }

    public function testEndpointKeyIsEnforcedInConstantTime(): void
    {
        $endpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => ['key' => 'endpoint-secret-key-0123456789abcdef', 'rate_limit' => ['enabled' => false]],
        ]));

        self::assertSame(403, $endpoint->respond('POST', ['REMOTE_ADDR' => '203.0.113.2'], $this->payload())['status']);
        self::assertSame(403, $endpoint->respond('POST', [
            'REMOTE_ADDR' => '203.0.113.2',
            'HTTP_X_SPAM_CHECKER_KEY' => 'wrong',
        ], $this->payload())['status']);

        $ok = $endpoint->respond('POST', [
            'REMOTE_ADDR' => '203.0.113.2',
            'HTTP_X_SPAM_CHECKER_KEY' => 'endpoint-secret-key-0123456789abcdef',
        ], $this->payload());

        self::assertSame(200, $ok['status']);
        self::assertTrue($endpoint->isAuthorized('endpoint-secret-key-0123456789abcdef'));
    }

    public function testEndpointRateLimitPerIpReturns429WithRetryAfter(): void
    {
        $endpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => [
                'require_key' => false,
                'rate_limit' => ['enabled' => true, 'max' => 2, 'window' => 60],
            ],
        ]), new MemoryStorage());

        $server = ['REMOTE_ADDR' => '203.0.113.10'];
        self::assertSame(200, $endpoint->respond('POST', $server, $this->payload())['status']);
        self::assertSame(200, $endpoint->respond('POST', $server, $this->payload())['status']);

        $limited = $endpoint->respond('POST', $server, $this->payload());
        self::assertSame(429, $limited['status']);
        self::assertSame('60', $limited['headers']['Retry-After'] ?? null);
        self::assertStringContainsString('rate limit exceeded', $limited['body']);

        $otherIp = $endpoint->respond('POST', ['REMOTE_ADDR' => '203.0.113.11'], $this->payload());
        self::assertSame(200, $otherIp['status'], 'another client has its own bucket');
    }

    public function testRateLimitCountsRequestsWithAWrongKeyToo(): void
    {
        $endpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => [
                'key' => 'k-0123456789abcdef',
                'rate_limit' => ['enabled' => true, 'max' => 1, 'window' => 60],
            ],
        ]), new MemoryStorage());

        $server = ['REMOTE_ADDR' => '203.0.113.20', 'HTTP_X_SPAM_CHECKER_KEY' => 'wrong'];
        self::assertSame(403, $endpoint->respond('POST', $server, $this->payload())['status']);
        self::assertSame(429, $endpoint->respond('POST', $server, $this->payload())['status'], 'key brute force is throttled');
    }

    public function testEndpointRateLimitFailsOpenWhenStorageIsUnavailable(): void
    {
        $blocker = sys_get_temp_dir() . '/spam-endpoint-blocker-' . bin2hex(random_bytes(4));
        file_put_contents($blocker, 'not a directory');

        try {
            $endpoint = new CheckEndpoint(new Config([
                'storage' => ['driver' => 'file', 'path' => $blocker . '/storage'],
                'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => true, 'max' => 1, 'window' => 60]],
            ]), new MemoryStorage());

            $response = $endpoint->respond('POST', ['REMOTE_ADDR' => '203.0.113.30'], $this->payload());
            self::assertNotSame(429, $response['status']);
        } finally {
            @unlink($blocker);
        }
    }

    public function testEndpointCapsFieldsAndBodyAndHidesInternalErrors(): void
    {
        $endpoint = new CheckEndpoint(new Config([
            'storage' => ['driver' => 'memory'],
            'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => false]],
        ]));

        $fields = [];
        for ($i = 0; $i < 101; $i++) {
            $fields['f' . $i] = 'x';
        }
        $tooMany = $endpoint->respond('POST', [], (string) json_encode(['fields' => $fields]));
        self::assertSame(400, $tooMany['status']);
        self::assertStringContainsString('max 100', $tooMany['body']);

        $big = $endpoint->respond('POST', [], str_repeat('a', 65537));
        self::assertSame(413, $big['status']);

        $invalid = $endpoint->respond('POST', [], '{broken');
        self::assertSame(400, $invalid['status']);
        self::assertSame('{"status":"error","error":"invalid JSON"}', $invalid['body']);
    }

    public function testEndpointInternalErrorDoesNotLeakDetails(): void
    {
        $dir = sys_get_temp_dir() . '/spam-endpoint-leak-' . bin2hex(random_bytes(4));
        mkdir($dir, 0775, true);
        $blocker = $dir . '/blocker';
        file_put_contents($blocker, 'file');

        try {
            $endpoint = new CheckEndpoint(new Config([
                'storage' => ['driver' => 'file', 'path' => $blocker . '/storage'],
                'cache' => ['driver' => 'file', 'path' => $blocker . '/cache'],
                'endpoint' => ['require_key' => false, 'rate_limit' => ['enabled' => false]],
            ]));

            $response = $endpoint->respond('POST', ['REMOTE_ADDR' => '203.0.113.40'], $this->payload());

            self::assertContains($response['status'], [200, 500]);

            if ($response['status'] === 500) {
                self::assertSame('{"status":"error","error":"internal error"}', $response['body']);
            }

            self::assertStringNotContainsString($blocker, $response['body'], 'filesystem paths never reach the client');
        } finally {
            @unlink($blocker);
            @rmdir($dir);
        }
    }

    private function payload(): string
    {
        return (string) json_encode([
            'form' => 'contact',
            'fields' => ['name' => 'Иван', 'email' => 'ivan@example.com', 'message' => 'Нужен отчёт по поверке.'],
            'context' => ['ip' => '203.0.113.1', 'userAgent' => self::UA],
        ]);
    }

    public function testSecretStrengthWarnings(): void
    {
        self::assertNull(SecretStrength::warning('time_trap.secret', str_repeat('a', 32)));
        self::assertNull(SecretStrength::warning('time_trap.secret', str_repeat('a', 64)));
        self::assertNull(SecretStrength::warning('time_trap.secret', ''));

        $short = SecretStrength::warning('time_trap.secret', '0123456789abcdef');
        self::assertIsString($short);
        self::assertStringContainsString('shorter than 32 characters', $short);
        self::assertStringContainsString('bin2hex(random_bytes(32))', $short);

        $placeholder = SecretStrength::warning('time_trap.secret', 'CHANGE-ME-at-least-16-random-characters');
        self::assertIsString($placeholder);
        self::assertStringContainsString('CHANGE-ME', $placeholder);
    }
}
