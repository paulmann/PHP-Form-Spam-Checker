<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit\Waf;

use FormSpamChecker\Waf\WafFinding;
use FormSpamChecker\Waf\WafVerdict;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class WafVerdictTest extends TestCase
{
    public function testToArrayExposesFindingsAndReasons(): void
    {
        $finding = new WafFinding(
            rule: 'sql_injection',
            severity: 90,
            hard: true,
            reason: 'SQL-injection signature detected',
            evidence: ['pattern' => '#union#'],
            location: 'field.message',
        );

        $verdict = new WafVerdict(true, 90, [$finding], WafVerdict::STATUS_BLOCKED);

        $array = $verdict->toArray();

        self::assertTrue($array['blocked']);
        self::assertSame('blocked', $array['status']);
        self::assertSame(90, $array['score']);
        self::assertSame(['sql_injection: SQL-injection signature detected'], $array['reasons']);

        $findings = $array['findings'];
        self::assertIsArray($findings);
        $first = $findings[0];
        self::assertIsArray($first);
        self::assertSame('sql_injection', $first['rule']);
        self::assertSame('field.message', $first['location']);
        self::assertSame(['pattern' => '#union#'], $first['evidence']);
    }

    public function testCleanFactoryHasNoFindings(): void
    {
        $verdict = WafVerdict::clean();

        self::assertFalse($verdict->blocked);
        self::assertSame(0, $verdict->score);
        self::assertSame([], $verdict->findings);
        self::assertSame([], $verdict->reasons());
        self::assertTrue($verdict->isClean());
        self::assertFalse($verdict->isSuspicious());
        self::assertFalse($verdict->isBlocked());
    }

    public function testReasonsAndRuleNamesAreUnique(): void
    {
        $first = new WafFinding('scanner', 40, false, 'scanner path requested');
        $second = new WafFinding('scanner', 40, false, 'scanner path requested');
        $third = new WafFinding('xss', 50, false, 'XSS signature detected');

        $verdict = new WafVerdict(false, 90, [$first, $second, $third], WafVerdict::STATUS_SUSPICIOUS);

        self::assertCount(2, $verdict->reasons());
        self::assertSame(['scanner', 'xss'], $verdict->ruleNames());
        self::assertTrue($verdict->isSuspicious());
    }

    public function testScoreOutOfRangeIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        self::assertInstanceOf(WafVerdict::class, new WafVerdict(true, 101, [], WafVerdict::STATUS_BLOCKED));
    }

    public function testUnknownStatusIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        self::assertInstanceOf(WafVerdict::class, new WafVerdict(false, 0, [], 'unknown'));
    }

    public function testFindingSeverityOutOfRangeIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        self::assertInstanceOf(WafFinding::class, new WafFinding('xss', 101, true, 'too severe'));
    }

    public function testEscalatesRequiresAnAbuseFinding(): void
    {
        $abuse = new WafFinding('sql_injection', 90, true, 'SQL-injection signature detected');
        self::assertTrue((new WafVerdict(true, 90, [$abuse], WafVerdict::STATUS_BLOCKED))->escalates());

        $reject = new WafFinding('protocol', 70, true, 'request body exceeds the configured limit', [], 'body', false, 'body_too_large');
        $verdict = new WafVerdict(true, 70, [$reject], WafVerdict::STATUS_BLOCKED);

        self::assertFalse($verdict->escalates());
        self::assertTrue($verdict->isReject());
    }

    public function testMixedFindingsEscalateWhenAnyFindingIsAbuse(): void
    {
        $reject = new WafFinding('protocol', 70, true, 'request body exceeds the configured limit', [], 'body', false, 'body_too_large');
        $abuse = new WafFinding('xss', 90, true, 'XSS signature detected');

        $verdict = new WafVerdict(true, 100, [$reject, $abuse], WafVerdict::STATUS_BLOCKED);

        self::assertTrue($verdict->escalates());
        self::assertFalse($verdict->isReject());
    }

    public function testCleanVerdictDoesNotEscalateOrReject(): void
    {
        $verdict = WafVerdict::clean();

        self::assertFalse($verdict->escalates());
        self::assertFalse($verdict->isReject());
    }
}
