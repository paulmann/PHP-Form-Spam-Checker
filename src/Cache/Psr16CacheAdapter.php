<?php

declare(strict_types=1);

namespace FormSpamChecker\Cache;

use Override;
use Psr\SimpleCache\CacheInterface as PsrSimpleCache;

/**
 * PSR-16 cache adapter.
 *
 * `CacheInterface` uses `ttl = 0` for "no explicit TTL / driver default"; PSR-16
 * uses `null` for that and treats `0` as "delete now", so the adapter maps
 * `0` to `null` instead of forwarding it.
 * @psalm-api
 */
final readonly class Psr16CacheAdapter implements CacheInterface
{
    public function __construct(private PsrSimpleCache $cache) {}

    /**
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    #[Override]
    public function get(string $key): mixed
    {
        return $this->cache->get(self::key($key));
    }

    /**
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    #[Override]
    public function set(string $key, mixed $value, int $ttl = 0): void
    {
        $this->cache->set(self::key($key), $value, $ttl > 0 ? $ttl : null);
    }

    /**
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    #[Override]
    public function has(string $key): bool
    {
        return $this->cache->has(self::key($key));
    }

    /**
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    #[Override]
    public function delete(string $key): void
    {
        $this->cache->delete(self::key($key));
    }

    /**
     * PSR-16 reserves `:`, `/`, `@`, `{`, `}` and `\`; internal keys such as
     * `abuseipdb:203.0.113.7` are hashed like Psr6CacheAdapter does.
     */
    private static function key(string $key): string
    {
        return 'fsc-' . hash('sha256', $key);
    }
}
