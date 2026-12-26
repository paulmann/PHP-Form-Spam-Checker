<?php

declare(strict_types=1);

namespace FormSpamChecker\Waf;

use InvalidArgumentException;

/**
 * One rule result: what was found, how bad it is and where.
 *
 * `hard` is the difference between "block the request" and "add suspicion
 * points"; it is a rule decision, not a threshold decision. The WAF aggregates
 * findings: any hard one blocks, soft ones accumulate up to 100.
 *
 * `escalate` is the difference between "abuse" and "reject": a finding that
 * escalates may be reported to Fail2Ban / the application auto-ban, while a
 * non-escalating finding only blocks this one request. A client that uploads a
 * file larger than `waf.max_body_bytes` made a protocol mistake, not an attack,
 * so that finding is a reject (`escalate = false`) and must never ban the IP.
 */
final readonly class WafFinding
{
    /**
     * A request body larger than the WAF text-scan budget. The guard answers
     * 413 with the configured limit and never reports the IP to Fail2Ban.
     */
    public const string CODE_BODY_TOO_LARGE = 'body_too_large';

    /**
     * @param  int                      $severity 0..100; contributes to the score
     * @param  array<string, mixed>     $evidence
     * @param  string                   $location where the match was found
     *                                            (`query.name`, `field.name`,
     *                                            `header.user-agent`, `uri`, `ip`, ...)
     * @param  bool                     $escalate whether the finding is abuse and may
     *                                            be reported to Fail2Ban / auto-ban
     * @param  string|null              $code     stable machine identifier for a
     *                                            reject kind (`body_too_large`)
     * @throws InvalidArgumentException
     */
    public function __construct(
        public string $rule,
        public int $severity,
        public bool $hard,
        public string $reason,
        public array $evidence = [],
        public string $location = '',
        public bool $escalate = true,
        public ?string $code = null,
    ) {
        if ($severity < 0 || $severity > 100) {
            throw new InvalidArgumentException(\sprintf(
                'WAF finding severity must be between 0 and 100, %d given for rule "%s".',
                $severity,
                $rule,
            ));
        }

        if ($code === self::CODE_BODY_TOO_LARGE && $escalate) {
            throw new InvalidArgumentException(\sprintf(
                'WAF finding "%s" must not escalate: an oversized body is a reject, not abuse.',
                self::CODE_BODY_TOO_LARGE,
            ));
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'rule' => $this->rule,
            'severity' => $this->severity,
            'hard' => $this->hard,
            'escalate' => $this->escalate,
            'code' => $this->code,
            'reason' => $this->reason,
            'location' => $this->location,
            'evidence' => $this->evidence,
        ];
    }
}
