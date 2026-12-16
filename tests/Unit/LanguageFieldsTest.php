<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Check\LanguageCheck;
use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Pipeline\SpamPipeline;
use FormSpamChecker\Support\LanguagePolicy;
use PHPUnit\Framework\TestCase;

/**
 * Per-field language rules: `language.fields` as a map, `language.exclude`,
 * `language.mixed_script` selection, evidence details, forms.<id> overrides
 * and fail-open on invalid configuration.
 */
final class LanguageFieldsTest extends TestCase
{
    /**
     * @param array<string, mixed> $fields
     * @param array<string, mixed> $overrides
     */
    private function request(array $fields, array $overrides = []): RequestData
    {
        return new RequestData(
            $fields + $overrides,
            '203.0.113.10',
            ['user-agent' => 'Mozilla/5.0 Chrome/140'],
            [],
            [],
            'POST',
            '/feedback.php',
            '',
            1_700_000_000,
            'feedback',
        );
    }

    /**
     * @param array<string, mixed> $language
     */
    private function config(array $language): Config
    {
        return new Config(['language' => $language + ['enabled' => true]]);
    }

    /**
     * @return array<string, mixed>
     */
    private function site4040484(): array
    {
        return [
            'enabled' => true,
            'fields' => [
                'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
                'message' => ['require_cyrillic' => true, 'min_letters' => 10, 'missing_score' => 40],
            ],
            'exclude' => ['email', 'phone', 'topic', 'page_url'],
            'mixed_script' => ['enabled' => true, 'fields' => ['name', 'message']],
        ];
    }

    public function testLatinNameInMapFormReachesSpamDespiteDefaultMaxScore(): void
    {
        $config = $this->config($this->site4040484());

        self::assertSame(40, $config->int('language.max_score', 0), 'default max_score is 40');

        $outcome = (new LanguageCheck($config))->check($this->request([
            'name' => 'John Smith',
            'message' => 'Нужен подбор аккумулятора для машины',
        ]));

        self::assertSame(60, $outcome->score, 'missing_score 60 is not truncated by the mixed-script cap');
        self::assertStringContainsString('no Cyrillic', $outcome->reason);

        $verdict = (new SpamPipeline([new LanguageCheck($config)]))->process(
            $this->request(['name' => 'John Smith', 'message' => 'Нужен подбор аккумулятора для машины']),
            $config,
        );

        self::assertTrue($verdict->isSpam(), 'a Latin-only name alone reaches the spam threshold of 60');
    }

    public function testLatinMessageAboveMinLettersIsSuspiciousNotSpam(): void
    {
        $check = new LanguageCheck($this->config($this->site4040484()));

        $long = $check->check($this->request(['name' => 'Иван', 'message' => 'Please call me back about the battery']));
        self::assertSame(40, $long->score, 'missing_score 40 on message is suspicious, below the spam threshold');
        self::assertSame(['message'], $long->evidence['fields_without_cyrillic']);

        $short = $check->check($this->request(['name' => 'Иван', 'message' => 'Call me']));
        self::assertSame(0, $short->score, 'a message shorter than min_letters=10 is not punished');

        $cyrillic = $check->check($this->request(['name' => 'Иван', 'message' => 'Нужен подбор аккумулятора для машины']));
        self::assertSame(0, $cyrillic->score);
    }

    public function testEmptyAndLetterlessValuesAreNotPunished(): void
    {
        $check = new LanguageCheck($this->config($this->site4040484()));

        self::assertSame(0, $check->check($this->request(['name' => 'Иван', 'message' => '']))->score);
        self::assertSame(0, $check->check($this->request(['name' => 'Иван', 'message' => '   ']))->score);
        self::assertSame(0, $check->check($this->request(['name' => 'Иван', 'message' => '8 800 555-35-35 !!!']))->score);
    }

    public function testExcludedFieldsAreNotCheckedByEitherSignal(): void
    {
        $language = $this->site4040484();
        $language['fields']['topic'] = ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60];
        $language['fields']['email'] = ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60];
        $check = new LanguageCheck($this->config($language));

        $outcome = $check->check($this->request([
            'name' => 'Иван',
            'message' => 'Нужен подбор аккумулятора для машины',
            'topic' => 'Delivery',
            'email' => 'john@example.com',
            'page_url' => 'https://example.com/Пpивет',
        ]));

        self::assertSame(0, $outcome->score, 'topic/email/page_url are excluded from both signals');
        self::assertSame([], $outcome->evidence, 'excluded fields never appear as mixed-script evidence');
    }

    public function testGlobalFieldsExcludeAlsoAppliesToLanguage(): void
    {
        $config = new Config([
            'fields' => ['exclude' => ['promo']],
            'language' => [
                'enabled' => true,
                'fields' => [
                    'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
                    'promo' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 60],
                ],
            ],
        ]);

        $outcome = (new LanguageCheck($config))->check($this->request(['name' => 'Иван', 'promo' => 'SUMMER SALE']));

        self::assertSame(0, $outcome->score);
    }

    public function testMinCyrillicRatio(): void
    {
        $check = new LanguageCheck($this->config([
            'enabled' => true,
            'fields' => [
                'message' => [
                    'require_cyrillic' => true,
                    'min_letters' => 5,
                    'missing_score' => 40,
                    'min_cyrillic_ratio' => 0.5,
                ],
            ],
        ]));

        $low = $check->check($this->request(['message' => 'Иван wants to buy a new battery today']));
        self::assertSame(40, $low->score, '1 Cyrillic letter out of 35 is below the ratio 0.5');
        self::assertSame(['message'], $low->evidence['fields_low_cyrillic_ratio']);
        self::assertSame([], $low->evidence['fields_without_cyrillic'] ?? []);
        self::assertSame(0.1333, $low->evidence['field_details']['message']['ratio']);
        self::assertSame(4, $low->evidence['field_details']['message']['cyrillic']);
        self::assertStringContainsString('ratio', $low->reason);
        self::assertStringContainsString('"message"', $low->reason);

        $enough = $check->check($this->request(['message' => 'Привет, нужен аккумулятор 60В']));
        self::assertSame(0, $enough->score);

        $noRatio = (new LanguageCheck($this->config($this->site4040484())))->check(
            $this->request(['name' => 'Иван', 'message' => 'Иван wants to buy a new battery today']),
        );
        self::assertSame(0, $noRatio->score, 'without min_cyrillic_ratio any Cyrillic letter satisfies the rule');
    }

    public function testMixedScriptSelectionAndEvidence(): void
    {
        $onlyName = new LanguageCheck($this->config([
            'enabled' => true,
            'mixed_script' => ['enabled' => true, 'fields' => ['name']],
        ]));

        $ignored = $onlyName->check($this->request(['name' => 'Иван', 'message' => 'Пpивет, нужен отчёт']));
        self::assertSame(0, $ignored->score, 'message is not selected for mixed-script');

        $selected = $onlyName->check($this->request(['name' => 'Ивaн', 'message' => 'Нужен отчёт']));
        self::assertGreaterThan(0, $selected->score);
        self::assertSame(['Ивaн'], $selected->evidence['mixed_words']);
        self::assertArrayHasKey('name', $selected->evidence['mixed_fields']);
        self::assertArrayNotHasKey('message', $selected->evidence['mixed_fields']);
        self::assertSame(4, $selected->evidence['mixed_fields']['name']['letters']);
        self::assertSame(3, $selected->evidence['mixed_fields']['name']['cyrillic']);
        self::assertSame(0.75, $selected->evidence['mixed_fields']['name']['ratio']);
        self::assertStringContainsString('name', $selected->reason);
    }

    public function testMixedScriptExcludeAndLegacyAllFields(): void
    {
        $legacy = new LanguageCheck($this->config(['enabled' => true, 'max_score' => 40]));
        $mixed = $legacy->check($this->request(['message' => 'Пpивет, нужен отчёт']));
        self::assertSame(20, $mixed->score, 'without mixed_script config every field is scanned, as in 2.3.0');

        $excluded = new LanguageCheck($this->config([
            'enabled' => true,
            'mixed_script' => ['enabled' => true, 'exclude' => ['message']],
        ]));
        self::assertSame(0, $excluded->check($this->request(['message' => 'Пpивет']))->score);

        $disabled = new LanguageCheck($this->config([
            'enabled' => true,
            'mixed_script' => ['enabled' => false],
        ]));
        self::assertSame(0, $disabled->check($this->request(['name' => 'Пpивет']))->score);
    }

    public function testMixedScriptScoreIsCappedByMaxScore(): void
    {
        $check = new LanguageCheck($this->config([
            'enabled' => true,
            'mixed_script_score' => 30,
            'max_score' => 40,
            'mixed_script' => ['enabled' => true, 'fields' => ['message']],
        ]));

        $outcome = $check->check($this->request(['message' => 'Пpивет и eщe oдин тeкст']));
        self::assertSame(40, $outcome->score);
        self::assertCount(4, $outcome->evidence['mixed_words']);
    }

    public function testMissingRulesInMapFallBackToGlobals(): void
    {
        $check = new LanguageCheck($this->config([
            'enabled' => true,
            'require_cyrillic' => true,
            'min_letters' => 3,
            'missing_score' => 50,
            'fields' => [
                'name' => ['min_letters' => 2],
                'comment' => true,
            ],
        ]));

        $short = $check->check($this->request(['name' => 'A', 'comment' => 'Ok']));
        self::assertSame(0, $short->score, 'name overrides min_letters=2, comment inherits min_letters=3');

        $name = $check->check($this->request(['name' => 'John', 'comment' => 'Ok']));
        self::assertSame(50, $name->score, 'missing_score comes from the global setting');
        self::assertSame(['name'], $name->evidence['fields_without_cyrillic']);
        self::assertSame(4, $name->evidence['field_details']['name']['letters']);
        self::assertSame(0, $name->evidence['field_details']['name']['cyrillic']);
    }

    public function testFieldNameVariantsMatchMapKeys(): void
    {
        $check = new LanguageCheck($this->config([
            'enabled' => true,
            'fields' => [
                'first_name' => ['require_cyrillic' => true, 'missing_score' => 60],
                'Message' => ['require_cyrillic' => true, 'min_letters' => 10, 'missing_score' => 40],
            ],
        ]));

        $variant = $check->check($this->request(['FirstName' => 'John']));
        self::assertSame(60, $variant->score);
        self::assertSame(['FirstName'], $variant->evidence['fields_without_cyrillic']);

        $message = $check->check($this->request(['firstName' => 'Иван', 'message' => 'Please call me back soon']));
        self::assertSame(40, $message->score);
        self::assertSame(['message'], $message->evidence['fields_without_cyrillic']);
    }

    public function testFormOverrideMergesIntoFieldsMap(): void
    {
        $config = new Config([
            'language' => $this->site4040484(),
            'forms' => [
                'register' => [
                    'language' => [
                        'fields' => [
                            'name' => ['missing_score' => 35],
                            'message' => ['require_cyrillic' => false],
                        ],
                    ],
                ],
            ],
        ]);

        $fields = ['name' => 'John', 'message' => 'Please call me back about the battery'];

        $global = (new LanguageCheck($config))->check($this->request($fields));
        self::assertSame(100, $global->score, 'global names 60 + message 40, capped at 100');

        $register = (new LanguageCheck($config->form('register')))->check($this->request($fields));
        self::assertSame(35, $register->score, 'form override changes missing_score and disables the message rule');
        self::assertSame(['name'], $register->evidence['fields_without_cyrillic']);
    }

    public function testInvalidConfigurationFailsOpenAndLogs(): void
    {
        $logFile = sys_get_temp_dir() . '/spam-language-log-' . bin2hex(random_bytes(4)) . '.log';
        $previousLog = \ini_get('error_log');
        ini_set('error_log', $logFile);

        try {
            $check = new LanguageCheck($this->config([
                'enabled' => true,
                'fields' => [
                    'name' => ['require_cyrillic' => 'yes', 'missing_score' => 60],
                    'comment' => ['require_cyrillic' => true, 'min_letters' => 0, 'missing_score' => 60],
                    'description' => ['require_cyrillic' => true, 'min_cyrillic_ratio' => 1.5, 'missing_score' => 60],
                    'unknown_type' => 'always',
                ],
            ]));

            $outcome = $check->check($this->request([
                'name' => 'John',
                'comment' => 'John',
                'description' => 'John Smith from London',
                'unknown_type' => 'John',
            ]));

            // description: require_cyrillic still applies, the invalid ratio was ignored.
            self::assertSame(60, $outcome->score);
            self::assertSame(['description'], $outcome->evidence['fields_without_cyrillic']);
            self::assertNull($outcome->evidence['field_details']['description']['min_cyrillic_ratio']);
        } finally {
            if (\is_string($previousLog)) {
                ini_set('error_log', $previousLog);
            }
        }

        self::assertFileExists($logFile);
        $logged = (string) file_get_contents($logFile);
        @unlink($logFile);

        self::assertStringContainsString('[language] configuration:', $logged);
        self::assertStringContainsString('language.fields.name.require_cyrillic must be a boolean', $logged);
        self::assertStringContainsString('language.fields.comment.min_letters must be an integer >= 1', $logged);
        self::assertStringContainsString('language.fields.description.min_cyrillic_ratio must be a number', $logged);
        self::assertStringContainsString('language.fields.unknown_type must be an array of rules', $logged);
    }

    public function testPolicyRejectsNonArrayFieldsAndReportsWarnings(): void
    {
        $policy = LanguagePolicy::fromConfig(new Config([
            'language' => [
                'enabled' => true,
                'fields' => 'name',
                'min_letters' => 0,
                'max_score' => 200,
                'exclude' => 'email',
                'mixed_script' => 'yes',
            ],
        ]));

        $warnings = implode("\n", $policy->warnings);

        self::assertStringContainsString('language.fields must be a list of field names or a map', $warnings);
        self::assertStringContainsString('language.min_letters must be an integer >= 1', $warnings);
        self::assertStringContainsString('language.max_score must be an integer between 1 and 100', $warnings);
        self::assertStringContainsString('language.exclude must be a list of field names', $warnings);
        self::assertStringContainsString('language.mixed_script must be a boolean or an array', $warnings);
        self::assertSame([], $policy->fields, 'invalid fields config disables field checks (fail-open)');
        self::assertSame(100, $policy->maxScore);
        self::assertSame(20, $policy->mixedScriptScore);
        self::assertTrue($policy->mixedScript['enabled']);
    }

    public function testPolicyToArrayDescribesEffectiveRules(): void
    {
        $policy = LanguagePolicy::fromConfig($this->config($this->site4040484()));
        $data = $policy->toArray();

        self::assertSame('map', $data['fields_source']);
        $fields = $data['fields'];
        self::assertIsArray($fields);
        self::assertCount(2, $fields);
        self::assertSame('message', $fields[1]['field']);
        self::assertSame(10, $fields[1]['min_letters']);
        self::assertSame(40, $fields[1]['missing_score']);
        self::assertSame(['enabled' => true, 'fields' => ['name', 'message'], 'exclude' => []], $data['mixed_script']);
        self::assertContains('email', $data['excluded']);
        self::assertContains('pageurl', $data['excluded'], 'excluded names are normalised');
    }

    public function testLegacyListBehaviourIsPreserved(): void
    {
        $config = new Config([
            'language' => [
                'enabled' => true,
                'require_cyrillic' => true,
                'missing_score' => 60,
                'min_letters' => 2,
                'fields' => ['name', 'fio'],
            ],
        ]);

        $outcome = (new LanguageCheck($config))->check($this->request([
            'name' => 'John',
            'fio' => 'Иванов Иван',
            'message' => 'Please call me back',
        ]));

        self::assertSame(60, $outcome->score);
        self::assertSame(['name'], $outcome->evidence['fields_without_cyrillic']);
        self::assertSame(CheckStatus::HAM, $outcome->status);
    }
}
