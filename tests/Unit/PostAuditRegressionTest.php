<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Bayes\CacheModelStorage;
use FormSpamChecker\Bayes\Classifier;
use FormSpamChecker\Bayes\Model;
use FormSpamChecker\Bayes\ModelStorageInterface;
use FormSpamChecker\Bayes\UnicodeTokenizer;
use FormSpamChecker\Cache\ArrayCache;
use FormSpamChecker\Check\BayesCheck;
use FormSpamChecker\Check\HoneypotCheck;
use FormSpamChecker\Cli\CheckCommand;
use FormSpamChecker\Cli\WafCommand;
use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Exception\StorageException;
use FormSpamChecker\FormProtector;
use FormSpamChecker\Integration\ReplayRequest;
use FormSpamChecker\Pipeline\SpamPipeline;
use FormSpamChecker\SpamChecker;
use FormSpamChecker\Status;
use FormSpamChecker\Storage\MemoryStorage;
use FormSpamChecker\Support\PathAccess;
use FormSpamChecker\Support\SpfEvaluator;
use FormSpamChecker\Support\SpfResult;
use FormSpamChecker\Support\TerminalSanitizer;
use FormSpamChecker\Support\UriNormalizer;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use FormSpamChecker\Tests\Unit\Dns\Fake\StubResolver;
use FormSpamChecker\Waf\Rules\CommandInjectionRule;
use FormSpamChecker\Waf\WafRequest;
use RuntimeException;

/**
 * Regression tests for the findings of the full static-analysis / OCR audit.
 */
final class PostAuditRegressionTest extends TempDirTestCase
{
    public function testTerminalSanitizerStripsCarriageReturns(): void
    {
        self::assertSame("ab[ESC]\n\t", TerminalSanitizer::sanitize("a\rb\x1b[31m\n\t"));
    }

    public function testUriNormalizerKeepsTrailingSlashForDotSegments(): void
    {
        self::assertSame('/admin/', UriNormalizer::normalize('/admin/x/..'));
        self::assertSame('/admin/', UriNormalizer::normalize('/admin/.'));
        self::assertSame('/', UriNormalizer::normalize('/admin/..'));
    }

    public function testWafRequestIsMultipartOnlyWhenTheMediaTypeIsMultipart(): void
    {
        $request = new WafRequest(body: '{"id":1}', contentType: 'application/json; multipart/x');

        self::assertFalse($request->isMultipart());
        self::assertSame('{"id":1}', $request->scannableBody());
        self::assertTrue(new WafRequest(contentType: 'Multipart/Form-Data; boundary=abc')->isMultipart());
    }

    public function testCommandInjectionRuleIgnoresQueryAndFormParameters(): void
    {
        $rule = new CommandInjectionRule(new Config());
        $benign = new WafRequest(
            method: 'POST',
            uri: '/orders?sort=asc&id=5&cat=2',
            ip: '203.0.113.5',
            body: 'email=a@b.c&id=5&dir=desc',
            contentType: 'application/x-www-form-urlencoded',
            contentLength: 32,
            headers: [
                'host' => 'example.ru',
                'content-type' => 'application/x-www-form-urlencoded',
                'user-agent' => 'Mozilla/5.0',
            ],
            query: ['sort' => 'asc', 'id' => '5', 'cat' => '2'],
        );

        self::assertNull($rule->inspect($benign));

        $attack = new WafRequest(
            method: 'POST',
            uri: '/orders',
            ip: '203.0.113.5',
            contentType: 'application/x-www-form-urlencoded',
            headers: ['host' => 'example.ru', 'user-agent' => 'Mozilla/5.0'],
            fields: ['message' => 'x; id; y'],
        );

        self::assertNotNull($rule->inspect($attack));
    }

    public function testUnicodeTokenizerKeepsCombiningMarks(): void
    {
        self::assertArrayHasKey('किताब', (new UnicodeTokenizer())->tokenize('किताब'));
    }

    public function testBayesLoneSignalIsCappedBelowSpamThreshold(): void
    {
        $config = new Config([
            'bayes' => ['enabled' => true, 'min_documents' => 2, 'threshold' => 0.5, 'score_scale' => 100],
        ]);
        $classifier = new Classifier(new CacheModelStorage(new ArrayCache(1000)), 2);
        $classifier->train('viagra casino bonus free money', true);
        $classifier->train('casino poker viagra bonus', true);
        $classifier->train('hello friend meeting tomorrow', false);
        $classifier->train('hello friend dinner tonight', false);

        $verdict = (new SpamPipeline([new BayesCheck($classifier, $config)]))
            ->process(new RequestData(['message' => 'viagra casino bonus free money']), $config);

        self::assertSame(Status::Suspicious, $verdict->status);
        self::assertLessThan(60, $verdict->score);
        self::assertGreaterThanOrEqual(30, $verdict->score);
    }

    public function testHoneypotIgnoresNumericFieldKeys(): void
    {
        $outcome = (new HoneypotCheck(new Config()))->check(new RequestData(fields: [
            0 => 'numeric-key value',
            'email' => 'user@example.com',
            'website' => 'user@example.com',
        ]));

        self::assertSame(CheckStatus::HAM, $outcome->status);
        self::assertSame(0, $outcome->score);
        self::assertSame('email', $outcome->evidence['autofill_ignored']['website']);
    }

    public function testHoneypotCheckUsesTheBehavioralStaticList(): void
    {
        $config = new Config([
            'honeypot' => ['fields' => ['_fs_hp'], 'traps' => []],
            'behavioral' => ['honeypot' => ['dynamic' => false, 'static' => ['_custom_trap']]],
        ]);

        $outcome = (new HoneypotCheck($config))->check(new RequestData(fields: ['_custom_trap' => 'bot-filled']));

        self::assertSame(CheckStatus::SPAM, $outcome->status);
        self::assertArrayHasKey('_custom_trap', $outcome->evidence['fields']);
    }

    public function testFormProtectorRendersDynamicHoneypotWhenStaticCheckIsDisabled(): void
    {
        $config = new Config([
            'storage' => ['driver' => 'memory'],
            'honeypot' => ['enabled' => false],
            'behavioral' => ['honeypot' => ['dynamic' => true, 'secret' => 'dynamic-honeypot-secret-0123456789']],
        ]);
        $protector = new FormProtector(new SpamChecker($config, new MemoryStorage()), $config);

        $html = $protector->fields('contact');

        self::assertMatchesRegularExpression('/name="_hp_[0-9a-f]{12}"/', $html);
        self::assertStringNotContainsString('name="_fs_hp"', $html);
    }

    public function testFormProtectorSkipsTokenWhenSecretIsMissing(): void
    {
        $config = new Config([
            'storage' => ['driver' => 'memory'],
            'time_trap' => ['enabled' => true, 'secret' => ''],
        ]);
        $protector = new FormProtector(new SpamChecker($config, new MemoryStorage()), $config);

        $html = $protector->fields('contact');

        self::assertStringContainsString('name="_fs_hp"', $html);
        self::assertStringNotContainsString('name="_fs_ts"', $html);
    }

    public function testPathAccessFailsWhenTheUserCannotBeResolved(): void
    {
        $result = PathAccess::check('storage', sys_get_temp_dir(), 'dir', 'no-such-user-audit-xyz');

        self::assertFalse($result['ok']);
        self::assertFalse($result['readable']);
        self::assertFalse($result['writable']);
        self::assertStringContainsString('cannot resolve user', $result['message']);
    }

    public function testSpfEvaluatorRejectsInvalidPrefixLength(): void
    {
        $dns = new StubResolver();
        $dns->txtRecords['example.com'] = ['v=spf1 a/33 -all'];
        $dns->txtRecords['bad.example'] = ['v=spf1 mx/abc -all'];
        $evaluator = new SpfEvaluator($dns);

        self::assertSame(SpfResult::PERMERROR, $evaluator->evaluate('example.com', '203.0.113.9')->result);
        self::assertSame(SpfResult::PERMERROR, $evaluator->evaluate('bad.example', '203.0.113.9')->result);
    }

    public function testArrayCacheUsesTheRealClockWhenNoneIsInjected(): void
    {
        $cache = new ArrayCache();
        sleep(1);
        $cache->set('key', 'value', 1);
        sleep(1);

        self::assertNull($cache->get('key'));
    }

    public function testClassifierRefusesToOverwriteAfterFailedLoad(): void
    {
        $storage = new class implements ModelStorageInterface {
            public function load(): ?Model
            {
                throw new RuntimeException('storage is down');
            }

            public function save(Model $model): void {}

            public function delete(): void {}
        };

        $classifier = new Classifier($storage, 1);
        $classifier->train('viagra casino bonus', true);

        $this->expectException(StorageException::class);
        $classifier->persist();
    }

    public function testReplayPreservesTheUploadFieldName(): void
    {
        $dir = $this->tempDir();
        $filesDir = $dir . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'record1';
        mkdir($filesDir, 0775, true);
        file_put_contents($filesDir . DIRECTORY_SEPARATOR . 'quote.pdf', 'PDFDATA');

        $record = [
            'request' => ['method' => 'POST', 'url' => 'https://example.ru/upload'],
            'payload' => [
                'stored' => true,
                'fields' => ['name' => 'John'],
                'files' => [[
                    'field' => 'document',
                    'name' => 'quote.pdf',
                    'type' => 'application/pdf',
                    'size' => 7,
                    'stored' => true,
                    'stored_path' => 'files/record1/quote.pdf',
                ]],
            ],
            'truncated' => false,
        ];

        $replay = ReplayRequest::fromRecord($record, null, $dir);

        self::assertStringContainsString('name="document"; filename="quote.pdf"', $replay->body);
    }

    public function testSiteConfigWafOverridesReachConfig(): void
    {
        $file = $this->tempDir() . '/site.php';
        file_put_contents(
            $file,
            "<?php return [\n"
            . "    'site' => 'example.ru',\n"
            . "    'mode' => 'enforce',\n"
            . "    'waf_mode' => 'block',\n"
            . "    'waf_skip' => ['#^/private#'],\n"
            . "    'config' => ['waf' => ['enabled' => true, 'mode' => 'monitor']],\n"
            . "];\n",
        );

        $config = Config::fromFile($file);

        self::assertTrue($config->bool('waf.enabled'));
        self::assertSame('block', $config->string('waf.mode'));
        self::assertSame(['#^/private#'], $config->array('waf.skip'));
    }

    public function testWafCommandHonoursMonitorModeSkipListAndRejectsLists(): void
    {
        $dir = $this->tempDir();
        $monitor = $dir . '/monitor.json';
        file_put_contents($monitor, '{"waf":{"enabled":true,"mode":"monitor"}}');
        $block = $dir . '/block.json';
        file_put_contents($block, '{"waf":{"enabled":true,"mode":"block"}}');

        $attack = json_encode([
            'method' => 'GET',
            'uri' => '/search',
            'headers' => ['host' => 'example.ru', 'user-agent' => 'Mozilla/5.0'],
            'query' => ['q' => '1 UNION SELECT password FROM users'],
        ], JSON_THROW_ON_ERROR);

        [$code, $out] = $this->runWafCommand(['--config=' . $monitor, '--json=' . $attack]);
        self::assertSame(0, $code);
        $decoded = json_decode($out, true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($decoded['blocked']);
        self::assertSame('blocked', $decoded['status']);

        $skippedPayload = json_decode($attack, true, 512, JSON_THROW_ON_ERROR);
        $skippedPayload['uri'] = '/admin/search';
        $skipped = json_encode($skippedPayload, JSON_THROW_ON_ERROR);
        [$code, $out] = $this->runWafCommand(['--config=' . $block, '--json=' . $skipped]);
        self::assertSame(0, $code);
        $decoded = json_decode($out, true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($decoded['blocked']);
        self::assertSame('clean', $decoded['status']);

        [$code, $out] = $this->runWafCommand(['--config=' . $block, '--json=' . $attack]);
        self::assertSame(2, $code);
        self::assertTrue(json_decode($out, true, 512, JSON_THROW_ON_ERROR)['blocked']);

        [$code, $out] = $this->runWafCommand(['--config=' . $block, '--json=[{"method":"POST"}]']);
        self::assertSame(3, $code);
        self::assertSame('error', json_decode($out, true, 512, JSON_THROW_ON_ERROR)['status']);

        [$code, , $err] = $this->runWafCommand(['--config=' . $block, 'not-base64!!']);
        self::assertSame(3, $code);
        self::assertStringContainsString('the positional argument', $err);
    }

    public function testCheckCommandRejectsMalformedPayloadsAndBodyIsNotAField(): void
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

        $request = $command->requestFromPayload(['form' => 'x', 'body' => 'raw body', 'email' => 'a@b.c'], 'x');
        self::assertSame(['email' => 'a@b.c'], $request->fields);

        self::assertSame(3, $command->run(['spam-check', '--json=[1,2]']));
        self::assertStringContainsString('Payload must be a JSON object', $err);

        $err = '';
        self::assertSame(3, $command->run(['spam-check', '--json={"fields":"oops"}']));
        self::assertStringContainsString('"fields" must be a JSON object', $err);

        $err = '';
        self::assertSame(3, $command->run(['spam-check', 'not-base64!!']));
        self::assertStringContainsString('the BASE64_PAYLOAD argument', $err);
    }

    /**
     * @param  list<string>                        $args
     * @return array{0: int, 1: string, 2: string}
     */
    private function runWafCommand(array $args): array
    {
        $out = '';
        $err = '';
        $command = new WafCommand(
            static function (string $text) use (&$out): void {
                $out .= $text;
            },
            static function (string $text) use (&$err): void {
                $err .= $text;
            },
            static fn(): string => '',
        );

        $code = $command->run(['waf-check', ...$args]);

        return [$code, $out, $err];
    }
}
