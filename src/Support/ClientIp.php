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
            foreach (explode(',', $forwarded) as $part) {
                $candidate = self::validIp($part);

                if ($candidate !== '') {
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
        $raw = $config->get('ip.trusted_proxies', []);

        if ($raw === [] || $raw === '' || $raw === null) {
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

            if ($entry !== '' && self::isValidCidr($entry)) {
                $list[] = $entry;
            }
        }

        return array_values(array_unique($list));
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

        return $bin === false ? '' : (string) inet_ntop($bin);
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
