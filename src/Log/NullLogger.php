<?php

declare(strict_types=1);

namespace FormSpamChecker\Log;

use Override;

/**
 * Logger that discards everything; useful in tests and CLI dry runs.
 * @psalm-api
 */
final readonly class NullLogger implements LoggerInterface
{
    /**
     * @param array<string, mixed> $context
     */
    #[Override]
    public function log(string $level, string $message, array $context = []): void {}

    /**
     * @param array<string, mixed> $context
     */
    #[Override]
    public function error(string $message, array $context = []): void {}

    /**
     * @param array<string, mixed> $context
     */
    #[Override]
    public function warning(string $message, array $context = []): void {}

    /**
     * @param array<string, mixed> $context
     */
    #[Override]
    public function info(string $message, array $context = []): void {}

    /**
     * @param array<string, mixed> $context
     */
    #[Override]
    public function debug(string $message, array $context = []): void {}
}
