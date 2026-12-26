<?php

declare(strict_types=1);

namespace FormSpamChecker\Data;

use FormSpamChecker\Config;
use FormSpamChecker\Status;
use InvalidArgumentException;

/**
 * Final verdict for one submission: status, capped score and every executed
 * check outcome (so a decision can always be explained after the fact).
 * @psalm-api
 */
final readonly class Verdict
{
    /**
     * @param  list<CheckOutcome>       $outcomes
     * @throws InvalidArgumentException
     */
    public function __construct(
        public Status $status,
        public int $score,
        public array $outcomes = [],
    ) {
        if ($score < 0 || $score > 100) {
            throw new InvalidArgumentException(\sprintf('Verdict score must be between 0 and 100, %d given.', $score));
        }
    }

    /**
     * @param  list<CheckOutcome>       $outcomes
     * @throws InvalidArgumentException
     * @throws InvalidArgumentException
     * @throws InvalidArgumentException
     */
    public static function fromOutcomes(array $outcomes, Config $config, bool $hardSpam, int $rawScore): self
    {
        $spamThreshold = $config->int('thresholds.spam', 60);
        $suspiciousThreshold = $config->int('thresholds.suspicious', 30);
        $score = max(0, min(100, $rawScore));

        if ($hardSpam || $score >= $spamThreshold) {
            return new self(Status::Spam, $hardSpam ? max($score, 1) : $score, $outcomes);
        }

        if ($score >= $suspiciousThreshold) {
            return new self(Status::Suspicious, $score, $outcomes);
        }

        return new self(Status::Clean, $score, $outcomes);
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function clean(): self
    {
        return new self(Status::Clean, 0);
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function spam(int $score = 100): self
    {
        return new self(Status::Spam, $score);
    }

    public function isSpam(): bool
    {
        return $this->status === Status::Spam;
    }

    public function isSuspicious(): bool
    {
        return $this->status === Status::Suspicious;
    }

    public function isClean(): bool
    {
        return $this->status === Status::Clean;
    }

    /**
     * @return list<string>
     */
    public function reasons(): array
    {
        $reasons = [];
        foreach ($this->flagged() as $outcome) {
            $reasons[] = $outcome->reason !== ''
                ? \sprintf('%s: %s', $outcome->check, $outcome->reason)
                : $outcome->check;
        }

        return $reasons;
    }

    /**
     * @return list<CheckOutcome>
     */
    public function flagged(): array
    {
        return array_values(array_filter(
            $this->outcomes,
            static fn(CheckOutcome $outcome): bool => $outcome->isFlagged(),
        ));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'status' => $this->status->value,
            'score' => $this->score,
            'reasons' => $this->reasons(),
            'checks' => array_map(
                static fn(CheckOutcome $outcome): array => $outcome->toArray(),
                $this->outcomes,
            ),
        ];
    }

    /**
     * @param  array<string, mixed>     $data
     * @throws InvalidArgumentException
     */
    public static function fromArray(array $data): self
    {
        /** @var mixed $statusValue */
        $statusValue = $data['status'] ?? '';
        $status = \is_string($statusValue) ? Status::tryFrom($statusValue) : null;

        if ($status === null) {
            throw new InvalidArgumentException('Verdict array has an unknown status.');
        }

        /** @var mixed $checks */
        $checks = $data['checks'] ?? [];
        if (!\is_array($checks)) {
            $checks = [];
        }

        $outcomes = [];
        /** @var mixed $check */
        foreach ($checks as $check) {
            if (!\is_array($check)) {
                continue;
            }

            /** @var mixed $name */
            $name = $check['check'] ?? 'unknown';
            if (!\is_string($name)) {
                $name = 'unknown';
            }

            /** @var mixed $checkStatusValue */
            $checkStatusValue = $check['status'] ?? '';
            $checkStatus = \is_string($checkStatusValue) ? CheckStatus::tryFrom($checkStatusValue) : null;

            /** @var mixed $checkScore */
            $checkScore = $check['score'] ?? 0;
            if (!\is_int($checkScore)) {
                $checkScore = 0;
            }

            /** @var mixed $reason */
            $reason = $check['reason'] ?? '';
            if (!\is_string($reason)) {
                $reason = '';
            }

            $evidence = [];
            /** @var mixed $rawEvidence */
            $rawEvidence = $check['evidence'] ?? [];
            if (\is_array($rawEvidence)) {
                /** @var mixed $evidenceValue */
                foreach ($rawEvidence as $evidenceKey => $evidenceValue) {
                    if (\is_string($evidenceKey)) {
                        $evidence = array_merge($evidence, [$evidenceKey => $evidenceValue]);
                    }
                }
            }

            $outcomes[] = new CheckOutcome(
                check: $name,
                status: $checkStatus ?? CheckStatus::HAM,
                score: min(100, max(0, $checkScore)),
                reason: $reason,
                evidence: $evidence,
            );
        }

        /** @var mixed $score */
        $score = $data['score'] ?? 0;
        if (!\is_int($score)) {
            $score = 0;
        }

        return new self($status, min(100, max(0, $score)), $outcomes);
    }
}
