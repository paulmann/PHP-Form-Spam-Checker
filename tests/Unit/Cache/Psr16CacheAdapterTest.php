<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit\Cache;

use FormSpamChecker\Cache\Psr16CacheAdapter;
use FormSpamChecker\Tests\Unit\Cache\Fake\FakePsr16Cache;
use PHPUnit\Framework\TestCase;

final class Psr16CacheAdapterTest extends TestCase
{
    private FakePsr16Cache $cache;

    private Psr16CacheAdapter $adapter;

    protected function setUp(): void
    {
        $this->cache = new FakePsr16Cache();
        $this->adapter = new Psr16CacheAdapter($this->cache);
    }

    private function key(string $key = 'k'): string
    {
        return 'fsc-' . hash('sha256', $key);
    }

    public function testGetReturnsTheStoredValue(): void
    {
        $this->cache->values[$this->key()] = ['score' => 42];

        self::assertSame(['score' => 42], $this->adapter->get('k'));
    }

    public function testGetReturnsNullOnAMiss(): void
    {
        self::assertNull($this->adapter->get('missing'));
    }

    public function testKeysWithReservedCharactersAreHashed(): void
    {
        $this->adapter->set('abuseipdb:203.0.113.7', 'v', 60);

        self::assertArrayHasKey($this->key('abuseipdb:203.0.113.7'), $this->cache->values);
        self::assertStringNotContainsString(':', array_key_first($this->cache->values) ?? '');
    }

    public function testPositiveTtlIsForwardedAsAnInteger(): void
    {
        $this->adapter->set('k', 'v', 3600);

        self::assertSame(3600, $this->cache->ttls[$this->key()]);
        self::assertSame('v', $this->cache->values[$this->key()]);
    }

    public function testZeroTtlMeansThePsr16DefaultLifetime(): void
    {
        $this->adapter->set('k', 'v', 0);

        self::assertNull($this->cache->ttls[$this->key()]);
    }

    public function testHasAndDeleteDelegateToThePsr16Cache(): void
    {
        $this->adapter->set('k', 'v');
        self::assertTrue($this->adapter->has('k'));

        $this->adapter->delete('k');
        self::assertFalse($this->adapter->has('k'));
        self::assertArrayNotHasKey($this->key(), $this->cache->values);
    }
}
