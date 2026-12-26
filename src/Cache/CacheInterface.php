<?php

declare(strict_types=1);

namespace FormSpamChecker\Cache;

/**
 * Simple key/value cache with TTL (PSR-16 shaped).
 *
 * Values are plain PHP data (scalars, arrays) serialised by the adapter. A
 * missing or expired key returns null. Storing `null` is not supported and
 * implementations may reject it; use `has()` for a presence check. A TTL of 0
 * (the default) means "no explicit TTL" — implementations should retain the
 * entry where the backend allows it, but a PSR-6/PSR-16 backend may apply its
 * own default lifetime, so callers that need persistence pass an explicit TTL.
 * @psalm-api
 */
interface CacheInterface
{
    /**
     * @return mixed The stored value, or null when the key is missing or expired.
     *               Storing null values is not supported; implementations may reject them.
     */
    public function get(string $key): mixed;

    /**
     * Store a value. `$ttl <= 0` means "no explicit TTL" (implementations should
     * retain the entry without automatic expiry where the backend allows it).
     */
    public function set(string $key, mixed $value, int $ttl = 0): void;

    public function has(string $key): bool;

    public function delete(string $key): void;
}
