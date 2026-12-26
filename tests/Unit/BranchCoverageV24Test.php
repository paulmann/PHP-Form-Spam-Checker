<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Check\LanguageCheck;
use FormSpamChecker\Check\LengthCheck;
use FormSpamChecker\Check\LinkCheck;
use FormSpamChecker\Cli\RejectedFormsCommand;
use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\Integration\RejectedStore;
use FormSpamChecker\Integration\SiteConfig;
use FormSpamChecker\Status;
use FormSpamChecker\Support\FieldFilter;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use ReflectionMethod;
use RuntimeException;

/**
 * Branch-level coverage for 2.4 additions: non-string form values, disabled
 * checks, invalid selectors, config file lookup edge cases and CLI errors.
 */
final class BranchCoverageV24Test extends TempDirTestCase
{
    private function request(): RequestData
    {
        return new RequestData(
            fields: ['name' => 'John Smith', 'message' => 'Please call me back'],
            ip: '203.0.113.77',
            headers: ['host' => 'example.ru', 'user-agent' => 'Mozilla/5.0 Chrome/140'],
            method: 'POST',
            uri: '/feedback.php',
            formId: 'feedback',
        );
    }

    private function verdict(): Verdict
    {
        return new Verdict(Status::Spam, 60, [
            CheckOutcome::suspicious('language', 60, '1 name field(s) contain no Cyrillic letters'),
        ]);
    }

    /**
     * @return array{0: int, 1: string, 2: string}
     */
    private function cli(array $args): array
    {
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

        $code = $command->run(['rejected-forms', ...$args]);

        return [$code, $out, $err];
    }

    public function testLanguageCheckInspectsArrayFieldValues(): void
    {
        $config = new Config([
            'language' => [
                'enabled' => true,
                'fields' => [
                    'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
                    'message' => ['require_cyrillic' => true, 'min_letters' => 4, 'missing_score' => 40],
                ],
                'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
            ],
        ]);

        $outcome = (new LanguageCheck($config))->check(new RequestData(
            fields: ['name' => ['John', 'Smith'], 'message' => ['Пpивет', 'x']],
        ));

        // Array fields are flattened by RequestData::content(): name loses the
        // Cyrillic requirement (60) and the mixed word in message adds 20.
        self::assertSame(80, $outcome->score);
        self::assertStringContainsString('no Cyrillic', $outcome->reason);
        self::assertStringContainsString('mix Cyrillic', $outcome->reason);
    }

    public function testLengthCheckDisabled(): void
    {
        $outcome = (new LengthCheck(new Config(['length' => ['enabled' => false]])))->check($this->request());

        self::assertSame('disabled', $outcome->reason);
        self::assertSame(0, $outcome->score);
    }

    public function testLinkHostParserEdgeCases(): void
    {
        $check = new LinkCheck(new Config());
        $host = new ReflectionMethod(LinkCheck::class, 'host');

        self::assertNull($host->invoke($check, 'not a url'));
        self::assertSame('example.com', $host->invoke($check, 'https://example.com/a'));
    }

    public function testFieldFilterStringAndInvalidSelectors(): void
    {
        $single = FieldFilter::forCheck(new Config(['links' => ['fields' => 'message']]), 'links');
        self::assertSame(['include' => ['message'], 'exclude' => []], $single->toArray());

        $map = FieldFilter::forCheck(
            new Config(['links' => ['fields' => ['include' => 'message', 'exclude' => 123]]]),
            'links',
        );
        self::assertSame(['include' => ['message'], 'exclude' => []], $map->toArray());
    }

    public function testSiteConfigLoadAndAliasEdgeCases(): void
    {
        $dir = $this->tempDir();
        $missing = $dir . '/missing.php';

        try {
            SiteConfig::load($missing);
            self::fail('a missing file must throw');
        } catch (RuntimeException $exception) {
            self::assertStringContainsString('not readable', $exception->getMessage());
        }

        file_put_contents($dir . '/default.php', "<?php return ['site' => 'default', 'mode' => 'off'];\n");
        file_put_contents(
            $dir . '/main.php',
            "<?php return ['site' => 'example.ru', 'aliases' => 'www.example.ru', 'hosts' => 123, 'mode' => 'enforce'];\n",
        );

        $located = SiteConfig::locate('www.example.ru', $dir);
        self::assertNotNull($located);
        self::assertSame('alias', $located['source']);
        self::assertSame('main.php', basename($located['file']));

        $empty = $this->tempDir();
        file_put_contents($empty . '/other.php', "<?php return ['site' => 'other.example', 'mode' => 'off'];\n");
        self::assertNull(SiteConfig::locate('', $empty), 'empty host matches nothing without default.php');
    }

    public function testRejectedFormsCommandErrorAndFilterBranches(): void
    {
        $root = $this->tempDir();
        $registry = $root . '/rejected/example.ru';
        $config = new Config([
            'storage' => ['driver' => 'file', 'path' => $root . '/var/sites/example.ru'],
            'log' => ['enabled' => false],
            'rejected' => ['enabled' => true, 'path' => $registry],
        ]);
        $record = RejectedStore::capture(
            $this->request(),
            $config,
            $this->verdict(),
            'example.ru',
            'feedback',
            RejectedStore::REASON_SPAM,
            ['HTTP_HOST' => 'example.ru', 'REQUEST_URI' => '/feedback.php'],
            [],
        );
        self::assertIsArray($record);
        $id = (string) $record['id'];
        $base = ['--path=' . $root . '/rejected', '--site=example.ru'];

        [$code, , $err] = $this->cli(['show']);
        self::assertSame(2, $code);
        self::assertStringContainsString('show requires a record id', $err);

        [$code, , $err] = $this->cli(['ignore']);
        self::assertSame(2, $code);
        self::assertStringContainsString('ignore requires a record id', $err);

        [$code, , $err] = $this->cli(['ignore', 'no-such-id', '--reason=test', ...$base]);
        self::assertSame(1, $code);
        self::assertStringContainsString('No record with id "no-such-id"', $err);

        [$code, , $err] = $this->cli(['list', '--limit', ...$base]);
        self::assertSame(2, $code);
        self::assertStringContainsString('requires a value', $err);

        [$code, , $err] = $this->cli(['list', 'one', 'two', 'three', ...$base]);
        self::assertSame(2, $code);
        self::assertStringContainsString('Too many arguments', $err);

        [$code, , $err] = $this->cli(['list', '--since=not-a-date', ...$base]);
        self::assertSame(2, $code);
        self::assertStringContainsString('--since expects YYYY-MM-DD', $err);

        [$code, $out] = $this->cli(['list', '--status=ignored', '--limit=1', '--since=2026-01-01', '--json', ...$base]);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('"count":0', $out);

        [$code, $out] = $this->cli(['ignore', $id, '--reason=false positive', '--json', ...$base]);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('"status":"ignored"', $out);

        $recording = $root . '/throwing-config.php';
        file_put_contents($recording, "<?php throw new RuntimeException('boom');\n");
        [$code, , $err] = $this->cli(['list', '--config=' . $recording]);
        self::assertSame(3, $code);
        self::assertStringContainsString('boom', $err);

        $storageConfig = $root . '/storage-config.php';
        file_put_contents(
            $storageConfig,
            "<?php return " . var_export([
                'storage' => ['driver' => 'file', 'path' => $root . '/var/sites/example.ru'],
                'log' => ['enabled' => false],
            ], true) . ";\n",
        );
        [$code, $out] = $this->cli(['list', '--config=' . $storageConfig, '--site=example.ru', '--json']);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('"count":0', $out);
    }

    public function testRejectedFormsCommandPrivateFormatters(): void
    {
        $command = new RejectedFormsCommand(
            static function (string $text): void {},
            static function (string $text): void {},
        );

        $formatValue = new ReflectionMethod(RejectedFormsCommand::class, 'formatValue');
        self::assertSame('[array 2 items]', $formatValue->invoke($command, [1, 2]));

        $text = new ReflectionMethod(RejectedFormsCommand::class, 'text');
        self::assertSame('', $text->invoke($command, ['not-scalar']));

        $formatPreview = new ReflectionMethod(RejectedFormsCommand::class, 'formatPreview');
        $preview = $formatPreview->invoke($command, [
            'method' => 'POST',
            'url' => 'https://example.ru/feedback.php',
            'content_type' => 'application/x-www-form-urlencoded',
            'body_bytes' => 10,
            'body_preview' => 'name=John',
            'headers' => ['host' => 'example.ru', 'x-odd' => ['array']],
            'warnings' => ['first warning', 42],
        ], ['language: one']);
        self::assertIsString($preview);
        self::assertStringContainsString('host: example.ru', $preview);
        self::assertStringContainsString('Warning: first warning', $preview);
        self::assertStringContainsString('x-odd:', $preview);

        $formatRecord = new ReflectionMethod(RejectedFormsCommand::class, 'formatRecord');
        $record = [
            'id' => '20261216-000000-abcdef',
            'ts' => '2026-12-16T10:00:00+03:00',
            'site' => 'example.ru',
            'form' => 'feedback',
            'status' => 'new',
            'reason' => 'spam',
            'source' => 'form',
            'client' => ['ip' => '203.0.113.77', 'user_agent' => 'Mozilla/5.0 Chrome/140'],
            'request' => ['method' => 'POST', 'uri' => '/feedback.php'],
            'payload' => [
                'fields' => ['name' => 'John Smith'],
                'body' => '',
                'body_bytes' => 0,
                'files' => ['not-an-array', ['name' => 'scan.pdf', 'size' => 10, 'type' => 'application/pdf', 'sha256' => str_repeat('a', 64)]],
            ],
            'verdict' => ['status' => 'spam', 'score' => 60, 'checks' => []],
        ];
        $rendered = $formatRecord->invoke($command, $record, false);
        self::assertIsString($rendered);
        self::assertStringContainsString('scan.pdf', $rendered);
    }
}
