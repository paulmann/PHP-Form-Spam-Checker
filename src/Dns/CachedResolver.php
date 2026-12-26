<?php

declare(strict_types=1);

namespace FormSpamChecker\Dns;

use FormSpamChecker\Cache\CacheInterface;
use Override;
use Throwable;

/**
 * Caching decorator for any resolver.
 *
 * Positive and negative answers are cached with a TTL so that a burst of form
 * submissions causes one DNS lookup instead of hundreds.
 */
final readonly class CachedResolver implements ResolverInterface
{
    public function __construct(
        private ResolverInterface $inner,
        private CacheInterface $cache,
        private int $ttl = 3600,
    ) {}

    /**
     * @return list<string>
     */
    #[Override]
    public function txt(string $name): array
    {
        return $this->remember('txt', $name);
    }

    /**
     * @return list<string>
     */
    #[Override]
    public function a(string $name): array
    {
        return $this->remember('a', $name);
    }

    /**
     * @return list<string>
     */
    #[Override]
    public function mx(string $name): array
    {
        return $this->remember('mx', $name);
    }

    /**
     * @return list<string>
     */
    private function remember(string $type, string $name): array
    {
        $key = 'dns:' . $type . ':' . strtolower(rtrim($name, '.'));

        try {
            /** @var mixed $cached */
            $cached = $this->cache->get($key);
        } catch (Throwable) {
            $cached = null;
        }

        if (\is_array($cached)) {
            return array_values(array_filter($cached, static fn(mixed $value): bool => \is_string($value)));
        }

        $records = match ($type) {
            'txt' => $this->inner->txt($name),
            'a' => $this->inner->a($name),
            'mx' => $this->inner->mx($name),
            default => [],
        };

        $ttl = max(1, $this->ttl);
        if ($records === []) {
            // Empty answers may be transient resolver failures: keep them briefly.
            $ttl = min($ttl, 60);
        }

        try {
            $this->cache->set($key, $records, $ttl);
        } catch (Throwable) {
            // A cache write failure must not discard a successful DNS lookup.
        }

        return $records;
    }
}
