<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Behavioral\Honeypot;
use FormSpamChecker\Check\DynamicHoneypotCheck;
use FormSpamChecker\Check\HoneypotCheck;
use FormSpamChecker\Config;
use FormSpamChecker\Context;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\FormProtector;
use FormSpamChecker\SpamChecker;
use FormSpamChecker\Storage\MemoryStorage;
use PHPUnit\Framework\TestCase;

/**
 * Autofill-echo guard (2.5.0): a honeypot value that duplicates a real field's
 * value — the browser/password-manager autofill seen on level2.ru — is not a
 * spam verdict. Also covers the shared-secret fallback that turns the dynamic
 * honeypot on for a site that only configured `time_trap.secret`.
 */
final class HoneypotAutofillGuardTest extends TestCase
{
    private const string TIME_SECRET = 'time-trap-shared-secret-0123456789';
    private const string NOW_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0';

    public function testStaticHoneypotIgnoresAutofilledDuplicate(): void
    {
        $check = new HoneypotCheck(new Config());

        $autofill = $check->check($this->request([
            'name' => 'Иван',
            'email' => 'mid1977@yandex.ru',
            'website' => 'mid1977@yandex.ru',
            '_fs_hp' => 'mid1977@yandex.ru',
        ]));

        self::assertSame(CheckStatus::HAM, $autofill->status);
        self::assertSame(0, $autofill->score);
        self::assertStringContainsString('duplicates field "email"', $autofill->reason);
        self::assertStringContainsString('autofill ignored', $autofill->reason);
        self::assertSame(['_fs_hp' => 'email', 'website' => 'email'], $autofill->evidence['autofill_ignored']);

        $bot = $check->check($this->request([
            'email' => 'mid1977@yandex.ru',
            'website' => 'https://spam.example',
        ]));

        self::assertSame(CheckStatus::SPAM, $bot->status);
        self::assertSame(100, $bot->score);
        self::assertArrayHasKey('website', $bot->evidence['fields']);
    }

    public function testAutofillGuardCanBeDisabled(): void
    {
        $config = new Config(['honeypot' => ['autofill_guard' => false]]);

        $outcome = (new HoneypotCheck($config))->check($this->request([
            'email' => 'mid1977@yandex.ru',
            'website' => 'mid1977@yandex.ru',
        ]));

        self::assertSame(CheckStatus::SPAM, $outcome->status);
        self::assertSame(100, $outcome->score);
    }

    public function testStaticTrapWebsiteIsStillCheckedWhenNotRendered(): void
    {
        $config = new Config(['honeypot' => ['fields' => [], 'traps' => ['website']]]);

        $outcome = (new HoneypotCheck($config))->check($this->request([
            'email' => 'user@example.com',
            'website' => 'bot-filled-unique-value',
        ]));

        self::assertSame(CheckStatus::SPAM, $outcome->status);
    }

    public function testDynamicHoneypotIgnoresAutofilledCandidate(): void
    {
        $config = new Config([
            'behavioral' => ['honeypot' => ['secret' => 'dynamic-honeypot-secret-0123456789']],
        ]);
        $name = (new Honeypot($config))->fieldName('register', 1_800_000_000);

        $autofill = (new DynamicHoneypotCheck($config))->check(new RequestData([
            'email' => 'user@example.com',
            $name => 'user@example.com',
        ], formId: 'register', now: 1_800_000_000));

        self::assertSame(CheckStatus::HAM, $autofill->status);
        self::assertSame(0, $autofill->score);
        self::assertSame('email', $autofill->evidence['autofill_field']);

        $bot = (new DynamicHoneypotCheck($config))->check(new RequestData([
            'email' => 'user@example.com',
            $name => 'bot-value',
        ], formId: 'register', now: 1_800_000_000));

        self::assertSame(CheckStatus::SPAM, $bot->status);
        self::assertSame(100, $bot->score);
    }

    public function testStaticModeIgnoresAutofilledDuplicate(): void
    {
        $config = new Config([
            'behavioral' => ['honeypot' => ['dynamic' => false, 'static' => ['_trap']]],
        ]);
        $check = new DynamicHoneypotCheck($config);

        $autofill = $check->check($this->request([
            'email' => 'user@example.com',
            '_trap' => 'user@example.com',
        ]));
        self::assertSame(CheckStatus::HAM, $autofill->status);
        self::assertStringContainsString('autofill ignored', $autofill->reason);

        $bot = $check->check($this->request(['email' => 'user@example.com', '_trap' => 'bot-unique']));
        self::assertSame(CheckStatus::SPAM, $bot->status);
    }

    public function testLevel2RegressionSharedSecretEnablesDynamicFieldAndAutofillPasses(): void
    {
        $config = new Config([
            'storage' => ['driver' => 'memory'],
            'time_trap' => ['enabled' => true, 'secret' => self::TIME_SECRET, 'min_seconds' => 0, 'max_seconds' => 86400],
            'language' => [
                'enabled' => true,
                'fields' => [
                    'name' => ['require_cyrillic' => true, 'min_letters' => 2, 'missing_score' => 40],
                    'message' => ['require_cyrillic' => true, 'min_letters' => 10, 'missing_score' => 40],
                ],
            ],
            'rate_limit' => ['enabled' => false],
            'log' => ['enabled' => false],
        ]);
        $protector = new FormProtector(new SpamChecker($config, new MemoryStorage()), $config);

        $html = $protector->fields('register');

        self::assertMatchesRegularExpression('/name="_hp_[0-9a-f]{12}"/', $html, 'dynamic field rendered from the shared secret');
        self::assertStringNotContainsString('name="website"', $html);
        self::assertStringNotContainsString('name="_fs_hp"', $html);

        self::assertSame(1, preg_match('/name="(_hp_[0-9a-f]{12})"/', $html, $dynamic));
        self::assertSame(1, preg_match('/name="_fs_ts" value="([^"]+)"/', $html, $token));

        $context = new Context('203.0.113.10', self::NOW_UA);

        // A real visitor whose browser autofilled the legacy hidden names with the e-mail.
        $autofilled = $protector->verify([
            '_fs_ts' => $token[1],
            $dynamic[1] => '',
            'name' => 'Иван',
            'email' => 'mid1977@yandex.ru',
            'message' => 'Хочу заказать внешний аудит сайта',
            'website' => 'mid1977@yandex.ru',
            '_fs_hp' => 'mid1977@yandex.ru',
        ], 'register', $context);

        self::assertFalse($autofilled->isSpam(), 'autofilled legacy traps must not reject a real registration');
        self::assertSame(0, $autofilled->score);

        // A bot that fills the rotating field gets the hard verdict.
        $bot = $protector->verify([
            '_fs_ts' => $token[1],
            $dynamic[1] => 'bot-value',
            'name' => 'Иван',
            'email' => 'bot@example.com',
            'message' => 'Хочу заказать внешний аудит сайта',
        ], 'register', $context);

        self::assertTrue($bot->isSpam());
        self::assertContains('dynamic_honeypot', array_map(
            static fn($outcome): string => $outcome->check ?? '',
            $bot->outcomes,
        ));
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function request(array $fields): RequestData
    {
        return new RequestData(
            fields: $fields,
            ip: '203.0.113.10',
            headers: ['user-agent' => self::NOW_UA],
            formId: 'register',
        );
    }
}
