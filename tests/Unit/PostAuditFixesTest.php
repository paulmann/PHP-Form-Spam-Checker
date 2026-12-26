<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Config;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\Status;
use FormSpamChecker\Support\PathAccess;
use FormSpamChecker\Support\TextNormalizer;
use FormSpamChecker\Support\UriNormalizer;
use PHPUnit\Framework\TestCase;

final class PostAuditFixesTest extends TestCase
{
    public function testInvalidBooleanFallsBackToDefault(): void
    {
        $config = new Config(['rate_limit' => ['enabled' => 'not-a-bool']]);

        self::assertTrue($config->bool('rate_limit.enabled', true));
    }

    public function testEmptySectionOverrideKeepsDefaults(): void
    {
        $config = (new Config(['honeypot' => ['enabled' => false]]))
            ->with(['honeypot' => []]);

        self::assertFalse($config->bool('honeypot.enabled', true));
    }

    public function testVerdictClampsNegativeRawScore(): void
    {
        $verdict = Verdict::fromOutcomes([], new Config(), false, -25);

        self::assertSame(0, $verdict->score);
        self::assertSame(Status::Clean, $verdict->status);
    }

    public function testPregFailureHelper(): void
    {
        @preg_match('/x/', 'x');

        self::assertFalse(TextNormalizer::pregFailed());
    }

    public function testPathAccessUserExistsReturnsBool(): void
    {
        self::assertFalse(PathAccess::userExists(''));
    }

    public function testUriNormalizerVariantsIncludeRawAndNormalised(): void
    {
        $variants = UriNormalizer::variants('/a/../b');

        self::assertContains('/a/../b', $variants);
        self::assertContains('/b', $variants);
    }
}
