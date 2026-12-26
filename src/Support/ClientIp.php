<?php

declare(strict_types=1);

namespace FormSpamChecker\Support;

use FormSpamChecker\Config;

/**
 * Resolve the client IP from a request's server array.
 *
 * Proxy headers (`CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For`) are
 * attacker-controlled unless the request arrived from a trusted reverse proxy.
 * They are ignored by default: the client is always `REMOTE_ADDR`. List the
 * proxy addresses or CIDR ranges in `ip.trusted_proxies` (alias
 * `waf.trusted_proxies`); only when `REMOTE_ADDR` belongs to that list is the
 * first valid header address accepted.
 *
 * Note for proxy operators: `CF-Connecting-IP` and `X-Real-IP` are trusted
 * only when the proxy is configured in `ip.trusted_proxies`; a reverse proxy
 * MUST overwrite (not append) these headers, otherwise a client-supplied value
 * would be trusted. Generic nginx does not strip `CF-Connecting-IP` by default.
 */
final class ClientIp
{
    /**
     * Headers checked first when the peer is a trusted proxy, in priority order.
     *
     * @var list<string>
     */
    public const array HEADERS = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP'];

    /**
     * @param array<mixed> $server
     */
    public static function resolve(array $server, ?Config $config = null): string
    {
        $remote = self::validIp(self::scalar($server['REMOTE_ADDR'] ?? null));

        if ($config === null || $remote === '' || !self::isTrusted($remote, $config)) {
            return $remote;
        }

        foreach (self::HEADERS as $header) {
            $candidate = self::validIp(self::scalar($server[$header] ?? null));

            if ($candidate !== '') {
                return $candidate;
            }
        }

        $forwarded = self::scalar($server['HTTP_X_FORWARDED_FOR'] ?? null);

        if ($forwarded !== '') {
            $parts = array_map(static fn(string $part): string => trim($part), explode(',', $forwarded));

            if (strtolower($config->string('ip.xff_position', 'rightmost')) === 'leftmost') {
                foreach ($parts as $part) {
                    $candidate = self::validIp($part);

                    if ($candidate !== '') {
                        return $candidate;
                    }
                }
            } else {
                // Count from the right: the trusted proxy appends the address
                // it saw, so the rightmost hop is the one it vouches for. A
                // malformed hop on the way breaks the chain and falls back to
                // REMOTE_ADDR instead of trusting attacker-controlled entries.
                for ($i = \count($parts) - 1; $i >= 0; $i--) {
                    $candidate = self::validIp($parts[$i]);

                    if ($candidate === '') {
                        return $remote;
                    }

                    if (self::isTrusted($candidate, $config)) {
                        continue;
                    }

                    return $candidate;
                }
            }
        }

        return $remote;
    }

    /**
     * Configured trusted proxy addresses / CIDR ranges, validated.
     *
     * @return list<string>
     */
    public static function trustedProxies(Config $config): array
    {
        /** @var mixed $raw */
        $raw = $config->get('ip.trusted_proxies', []);

        if ($raw === [] || $raw === '' || $raw === null) {
            /** @var mixed $raw */
            $raw = $config->get('waf.trusted_proxies', []);
        }

        if (\is_string($raw)) {
            $raw = [$raw];
        }

        if (!\is_array($raw)) {
            return [];
        }

        $list = [];

        foreach ($raw as $entry) {
            if (!\is_string($entry)) {
                continue;
            }

            $entry = trim($entry);

            if ($entry !== '' && self::isValidCidr($entry) && !self::isCatchAll($entry)) {
                $list[] = $entry;
            }
        }

        return array_values(array_unique($list));
    }

    /**
     * A catch-all or unspecified entry would trust every peer and turn proxy
     * headers into a full client-IP spoofing primitive.
     */
    private static function isCatchAll(string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        $subnet = $parts[0];
        $prefix = $parts[1] ?? null;

        if ($prefix !== null && (int) $prefix === 0) {
            return true;
        }

        $bin = @inet_pton($subnet);

        if ($bin === false) {
            return true;
        }

        return $bin === str_repeat("\0", \strlen($bin));
    }

    public static function isTrusted(string $ip, Config $config): bool
    {
        foreach (self::trustedProxies($config) as $cidr) {
            if (self::matches($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    private static function matches(string $ip, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        $subnet = self::validIp($parts[0]);

        if ($subnet === '') {
            return false;
        }

        $prefix = $parts[1] ?? null;
        $ipBin = @inet_pton($ip);
        $subnetBin = @inet_pton($subnet);

        if ($ipBin === false || $subnetBin === false || \strlen($ipBin) !== \strlen($subnetBin)) {
            return false;
        }

        $maxBits = \strlen($ipBin) * 8;
        $bits = $maxBits;

        if ($prefix !== null) {
            if (!ctype_digit($prefix)) {
                return false;
            }

            $bits = (int) $prefix;

            if ($bits < 0 || $bits > $maxBits) {
                return false;
            }
        }

        $fullBytes = intdiv($bits, 8);
        $remainder = $bits % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }

        if ($remainder === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remainder)) & 0xFF;

        return (\ord($ipBin[$fullBytes]) & $mask) === (\ord($subnetBin[$fullBytes]) & $mask);
    }

    /**
     * Canonical valid IP address, or '' for anything else. Accepts IPv4:port
     * and bracketed IPv6 with an optional port; junk like "unknown" is ignored.
     */
    private static function validIp(mixed $value): string
    {
        if (!\is_scalar($value)) {
            return '';
        }

        $value = trim((string) $value);

        if (preg_match('/^\[([^\]]+)\](?::\d+)?$/', $value, $matches) === 1) {
            $value = $matches[1];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $value, $matches) === 1) {
            $value = $matches[1];
        }

        if (filter_var($value, FILTER_VALIDATE_IP) === false) {
            return '';
        }

        $bin = @inet_pton($value);

        if ($bin === false) {
            return '';
        }

        // Canonicalise IPv4-mapped IPv6 (::ffff:203.0.113.1) to plain IPv4 so
        // storage keys and CIDR comparisons do not treat it as a different IP.
        if (\strlen($bin) === 16 && substr($bin, 0, 10) === str_repeat("\0", 10) && substr($bin, 10, 2) === "\xff\xff") {
            $mapped = @inet_ntop(substr($bin, 12));

            return \is_string($mapped) ? $mapped : '';
        }

        $canonical = @inet_ntop($bin);

        return \is_string($canonical) ? $canonical : '';
    }

    private static function isValidCidr(string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        $subnet = self::validIp($parts[0]);

        if ($subnet === '') {
            return false;
        }

        if (!isset($parts[1])) {
            return true;
        }

        if (!ctype_digit($parts[1])) {
            return false;
        }

        $max = str_contains($subnet, ':') ? 128 : 32;

        return (int) $parts[1] <= $max;
    }

    private static function scalar(mixed $value): string
    {
        return \is_scalar($value) ? (string) $value : '';
    }
}
