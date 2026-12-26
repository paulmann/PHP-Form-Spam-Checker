<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Bayes\CacheModelStorage;
use FormSpamChecker\Bayes\Classifier;
use FormSpamChecker\Bayes\Model;
use FormSpamChecker\Cache\ArrayCache;
use FormSpamChecker\Cache\NullCache;
use FormSpamChecker\Check\BayesCheck;
use FormSpamChecker\Cli\CheckCommand;
use FormSpamChecker\Cli\DoctorCommand;
use FormSpamChecker\Cli\RejectedFormsCommand;
use FormSpamChecker\Config;
use FormSpamChecker\Context;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\Integration\RejectedStore;
use FormSpamChecker\Integration\ReplayRequest;
use FormSpamChecker\SpamChecker;
use FormSpamChecker\Status;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use InvalidArgumentException;
use ReflectionMethod;

/**
 * Edge branches that keep the coverage gate green and guard the audit fixes.
 */
final class CoverageGapTest extends TempDirTestCase
{
    public function testModelRejectsNonPositiveTokenCounts(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new Model(['spam' => 0]);
    }

    public function testBayesCheckUsesDefaultJsFieldWhenConfiguredEmpty(): void
    {
        $config = new Config([
            'bayes' => ['enabled' => true, 'min_documents' => 2, 'threshold' => 0.5, 'score_scale' => 100],
            'behavioral' => ['js_challenge' => ['field' => '']],
        ]);
        $classifier = new Classifier(new CacheModelStorage(new ArrayCache(1000)), 2);
        $classifier->train('viagra casino bonus free money', true);
        $classifier->train('casino poker viagra bonus', true);
        $classifier->train('hello friend meeting tomorrow', false);
        $classifier->train('hello friend dinner tonight', false);

        $outcome = (new BayesCheck($classifier, $config))->check(
            new RequestData(['message' => 'viagra casino bonus free money', '_js' => '42']),
        );

        self::assertSame(CheckStatus::HAM, $outcome->status);
        self::assertGreaterThan(0, $outcome->score);
    }

    public function testConfigFallsBackForNonScalarBoolAndNonArrayFormOverride(): void
    {
        $config = new Config([
            'flag' => ['not-scalar'],
            'forms' => ['contact' => 'not-an-array'],
        ]);

        self::assertTrue($config->bool('flag', true));
        self::assertSame(60, $config->form('contact')->int('thresholds.spam'));
    }

    public function testVerdictReasonsUseCheckNameWhenReasonEmpty(): void
    {
        $verdict = new Verdict(Status::Suspicious, 10, [
            CheckOutcome::suspicious('bare_check', 10, ''),
        ]);

        self::assertSame(['bare_check'], $verdict->reasons());
    }

    public function testRejectedStoreDirectoryForMapsDotOnlySiteToDefault(): void
    {
        $root = $this->tempDir();
        $config = new Config(['storage' => ['path' => $root . '/var/sites/example.ru']]);

        self::assertStringEndsWith('rejected' . DIRECTORY_SEPARATOR . 'default', RejectedStore::directoryFor($config, '..'));
    }

    public function testRejectedFormsCommandDotSiteAndEpochSince(): void
    {
        $root = $this->tempDir();
        $configFile = $root . '/config.json';
        file_put_contents($configFile, json_encode([
            'storage' => ['driver' => 'memory', 'path' => $root . '/var/sites/example.ru'],
            'cache' => ['driver' => 'memory'],
            'log' => ['enabled' => false],
        ], JSON_THROW_ON_ERROR));

        $out = '';
        $err = '';
        $command = new RejectedFormsCommand(
            static function (string $text) use (&$out): void {
                $out .= $text;
            },
            static function (string $text) use (&$err): void {
                $err .= $text;
            },
        );

        self::assertSame(0, $command->run(['rejected-forms', 'list', '--config=' . $configFile, '--site=..']), $err);
        self::assertSame(0, $command->run(['rejected-forms', 'list', '--config=' . $configFile, '--since=1']), $err);
    }

    public function testCheckCommandParseAndPayloadErrors(): void
    {
        $out = '';
        $err = '';
        $command = new CheckCommand(
            static function (string $text) use (&$out): void {
                $out .= $text;
            },
            static function (string $text) use (&$err): void {
                $err .= $text;
            },
            static fn(): string => '',
        );

        self::assertSame(3, $command->run(['spam-check', '--json=']));
        self::assertStringContainsString('Empty payload', $err);

        $err = '';
        self::assertSame(3, $command->run(['spam-check', '--json']));
        self::assertStringContainsString('requires a value', $err);

        $err = '';
        self::assertSame(3, $command->run(['spam-check', 'a', 'b']));
        self::assertStringContainsString('Only one positional payload', $err);

        $err = '';
        self::assertSame(3, $command->run(['spam-check', '--stdin']));
        self::assertStringContainsString('No payload', $err);
    }

    public function testDoctorCommandHelperBranches(): void
    {
        $describe = new ReflectionMethod(DoctorCommand::class, 'describe');
        self::assertSame('null', $describe->invoke(null, null));

        $text = new ReflectionMethod(DoctorCommand::class, 'text');
        self::assertSame('42', $text->invoke(null, 42));

        $out = '';
        $doctor = new DoctorCommand(
            static function (string $text) use (&$out): void {
                $out .= $text;
            },
            static function (string $text): void {},
        );
        $emit = new ReflectionMethod(DoctorCommand::class, 'emitJson');
        $emit->invoke($doctor, ['value' => NAN]);
        self::assertStringContainsString('result encoding failed', $out);
    }

    public function testRequestDataContainsArrayBranches(): void
    {
        $contains = new ReflectionMethod(RequestData::class, 'containsArray');

        self::assertFalse($contains->invoke(null, 'scalar', 999));
        self::assertTrue($contains->invoke(null, [['nested']], 0));
    }

    public function testSpamCheckerCacheDriversAndLegacyReferer(): void
    {
        self::assertInstanceOf(NullCache::class, SpamChecker::createCache(new Config(['cache' => ['driver' => 'null']])));

        $fromLegacy = new ReflectionMethod(SpamChecker::class, 'requestFromLegacy');
        $checker = new SpamChecker(new Config(['storage' => ['driver' => 'memory']]));
        $request = $fromLegacy->invoke(
            $checker,
            ['name' => 'Иван'],
            new Context(referer: 'https://example.ru/contacts/'),
            'contact',
        );

        self::assertInstanceOf(RequestData::class, $request);
        self::assertSame('https://example.ru/contacts/', $request->header('referer'));
    }

    public function testReplayRequestPortComparison(): void
    {
        $withPort = ['request' => ['url' => 'http://example.ru:8080/lead', 'method' => 'POST']];
        self::assertStringContainsString(
            'different port',
            (string) ReplayRequest::checkTarget($withPort, 'http://example.ru:9090/lead', false),
        );

        $defaultPort = ['request' => ['url' => 'http://example.ru/lead', 'method' => 'POST']];
        self::assertStringContainsString(
            'different port',
            (string) ReplayRequest::checkTarget($defaultPort, 'http://example.ru:81/lead', false),
        );
    }
}
