<?php

declare(strict_types=1);

namespace FormSpamChecker;

use FormSpamChecker\Support\ClientIp;

/**
 * Request context that is not part of the submitted fields.
 *
 * Everything here is untrusted input: the checker only uses it as a signal and
 * never interpolates it into SQL, shell commands or HTML.
 * @psalm-api
 */
final class Context
{
    public function __construct(
        public readonly string $ip = '',
        public readonly string $userAgent = '',
        public readonly string $referer = '',
        public readonly string $page = '',
        public readonly ?int $now = null,
    ) {}

    public function timestamp(): int
    {
        return $this->now ?? time();
    }

    /**
     * Build the context from the current request superglobals.
     */
    public static function fromGlobals(?Config $config = null): self
    {
        /** @var array<string, mixed> $server */
        $server = $_SERVER;

        return self::fromServer($server, $config);
    }

    /**
     * Build the context from an explicit server array.
     *
     * The client IP is REMOTE_ADDR; proxy headers are honoured only when the
     * peer is in `ip.trusted_proxies` ({@see ClientIp::resolve()}).
     *
     * @param array<string, mixed> $server
     */
    public static function fromServer(array $server, ?Config $config = null): self
    {
        $ip = ClientIp::resolve($server, $config);

        return new self(
            ip: $ip,
            userAgent: isset($server['HTTP_USER_AGENT']) && \is_string($server['HTTP_USER_AGENT'])
                ? mb_substr($server['HTTP_USER_AGENT'], 0, 512)
                : '',
            referer: isset($server['HTTP_REFERER']) && \is_string($server['HTTP_REFERER'])
                ? mb_substr($server['HTTP_REFERER'], 0, 1024)
                : '',
            page: isset($server['REQUEST_URI']) && \is_string($server['REQUEST_URI'])
                ? mb_substr($server['REQUEST_URI'], 0, 512)
                : '',
        );
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        /** @var mixed $nowValue */
        $nowValue = $data['now'] ?? null;
        $now = null;

        if (\is_int($nowValue) || \is_string($nowValue)) {
            $parsed = filter_var($nowValue, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            if (\is_int($parsed)) {
                $now = $parsed;
            }
        }

        return new self(
            ip: self::str($data, 'ip'),
            userAgent: self::str($data, 'userAgent', 'user_agent', 'ua'),
            referer: self::str($data, 'referer'),
            page: self::str($data, 'page'),
            now: $now,
        );
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function str(array $data, string ...$keys): string
    {
        foreach ($keys as $key) {
            if (isset($data[$key]) && \is_string($data[$key])) {
                return $data[$key];
            }
        }

        return '';
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'ip' => $this->ip,
            'userAgent' => $this->userAgent,
            'referer' => $this->referer,
            'page' => $this->page,
            'now' => $this->timestamp(),
        ];
    }
}
