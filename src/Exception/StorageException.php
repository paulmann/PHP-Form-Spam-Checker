<?php

declare(strict_types=1);

namespace FormSpamChecker\Exception;

use RuntimeException;

/**
 * Thrown when the counter storage cannot be read or written.
 * @psalm-api
 */
class StorageException extends RuntimeException {}
