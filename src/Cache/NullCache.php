<?php

declare(strict_types=1);

namespace FormSpamChecker\Cache;

use Override;

/**
 * Null cache: used when remote checks are disabled or in "no cache" tests.
 */
final readonly class NullCache implements CacheInterface
{
    #[Override]
    public function get(string $key): mixed
    {
        return null;
    }

    #[Override]
    public function set(string $key, mixed $value, int $ttl = 0): void {}

    #[Override]
    public function has(string $key): bool
    {
        return false;
    }

    #[Override]
    public function delete(string $key): void {}
}
