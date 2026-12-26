<?php

declare(strict_types=1);

namespace FormSpamChecker\Dns;

use Override;

/**
 * Resolver backed by PHP's DNS functions.
 *
 * DNS failures degrade to empty results: a broken resolver must never block a
 * form (checks interpret the empty answer as UNCERTAIN or as a scored signal
 * according to their configuration).
 */
final readonly class DnsGetRecordResolver implements ResolverInterface
{
    /**
     * @return list<string>
     */
    #[Override]
    public function txt(string $name): array
    {
        $records = @dns_get_record($name, DNS_TXT);

        if (!\is_array($records)) {
            return [];
        }

        $values = [];
        foreach ($records as $record) {
            if (isset($record['entries']) && \is_array($record['entries'])) {
                $parts = [];
                /** @var mixed $part */
                foreach ($record['entries'] as $part) {
                    if (\is_string($part)) {
                        $parts[] = $part;
                    }
                }
                $values[] = implode('', $parts);
                continue;
            }

            if (isset($record['txt']) && \is_string($record['txt'])) {
                $values[] = $record['txt'];
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    #[Override]
    public function a(string $name): array
    {
        $records = @dns_get_record($name, DNS_A);

        if (!\is_array($records)) {
            return [];
        }

        $values = [];
        foreach ($records as $record) {
            if (isset($record['ip']) && \is_string($record['ip'])) {
                $values[] = $record['ip'];
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    #[Override]
    public function mx(string $name): array
    {
        $records = @dns_get_record($name, DNS_MX);

        if (!\is_array($records)) {
            return [];
        }

        $values = [];
        foreach ($records as $record) {
            if (!isset($record['target']) || !\is_string($record['target'])) {
                continue;
            }

            $target = strtolower(rtrim($record['target'], '.'));
            // RFC 7505 null MX ("MX 0 ."): no mail host exists.
            if ($target === '') {
                continue;
            }

            $values[] = $target;
        }

        return $values;
    }
}
