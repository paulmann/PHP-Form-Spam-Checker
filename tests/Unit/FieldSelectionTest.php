<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Check\KeywordCheck;
use FormSpamChecker\Check\LengthCheck;
use FormSpamChecker\Check\LinkCheck;
use FormSpamChecker\Check\RepetitionCheck;
use FormSpamChecker\Check\XssCheck;
use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use PHPUnit\Framework\TestCase;

/**
 * Unified field selection (`fields` as list or {include, exclude}, `exclude`,
 * legacy `keywords.scan_fields`, global `fields.exclude`) for the text checks.
 */
final class FieldSelectionTest extends TestCase
{
    /**
     * @param array<string, mixed> $fields
     */
    private function request(array $fields): RequestData
    {
        return new RequestData($fields, '203.0.113.10', ['user-agent' => 'Mozilla/5.0 Chrome/140']);
    }

    public function testLinksExcludeDropsOneFieldOnly(): void
    {
        $fields = [
            'message' => 'Нужна помощь по аккумулятору для машины',
            'page_url' => 'https://example.com/a https://example.com/b https://example.com/c',
        ];

        $default = (new LinkCheck(new Config()))->check($this->request($fields));
        self::assertSame(15, $default->score, 'page_url counts as text by default');

        $excluded = (new LinkCheck(new Config(['links' => ['exclude' => ['page_url']]])))->check($this->request($fields));
        self::assertSame(0, $excluded->score);

        $mapExclude = (new LinkCheck(new Config([
            'links' => ['fields' => ['include' => ['message'], 'exclude' => ['pageUrl']]],
        ])))->check($this->request($fields));
        self::assertSame(0, $mapExclude->score, 'field names match ignoring case and separators');
    }

    public function testLinksFieldsListIncludesOnlyChosenFields(): void
    {
        $fields = [
            'message' => 'https://a.example https://b.example https://c.example',
            'page_url' => 'https://example.com/feedback',
        ];

        $default = (new LinkCheck(new Config()))->check($this->request($fields));
        self::assertSame(30, $default->score, '3 links in message + 1 in page_url = 4, two above the limit of 2');

        $onlyPageUrl = (new LinkCheck(new Config(['links' => ['fields' => ['page_url']]])))->check($this->request($fields));
        self::assertSame(0, $onlyPageUrl->score, 'message is not in the include list');

        $onlyMessage = (new LinkCheck(new Config(['links' => ['fields' => ['message']]])))->check($this->request($fields));
        self::assertSame(15, $onlyMessage->score);
    }

    public function testGlobalExcludeWinsOverPerCheckInclude(): void
    {
        $config = new Config([
            'fields' => ['exclude' => ['website']],
            'links' => ['fields' => ['website', 'message']],
        ]);

        $outcome = (new LinkCheck($config))->check($this->request([
            'website' => 'https://a.example https://b.example https://c.example',
            'message' => 'Нужна помощь по аккумулятору',
        ]));

        self::assertSame(0, $outcome->score, 'a globally excluded field is never inspected');
    }

    public function testKeywordsLegacyScanFieldsAndNewKeys(): void
    {
        $fields = [
            'subject' => 'casino bonus',
            'message' => 'Нужна помощь по аккумулятору',
        ];

        $default = (new KeywordCheck(new Config()))->check($this->request($fields));
        self::assertSame(12, $default->score);

        $legacy = (new KeywordCheck(new Config(['keywords' => ['scan_fields' => ['message']]])))->check($this->request($fields));
        self::assertSame(0, $legacy->score, 'scan_fields still limits the scan');

        $newList = (new KeywordCheck(new Config(['keywords' => ['fields' => ['subject']]])))->check($this->request($fields));
        self::assertSame(12, $newList->score, 'keywords.fields replaces the legacy scan_fields');

        $exclude = (new KeywordCheck(new Config(['keywords' => ['exclude' => ['subject']]])))->check($this->request($fields));
        self::assertSame(0, $exclude->score);
    }

    public function testLengthAndRepetitionRespectTheirOwnExclusions(): void
    {
        $fields = [
            'message' => 'Нужна помощь по аккумулятору',
            'page_url' => 'https://example.com/p1 https://example.com/p2 https://example.com/p3 https://example.com/p4',
            'comment' => str_repeat('a', 60),
        ];

        $lengthConfig = new Config(['length' => ['max' => 50, 'exclude' => ['page_url']]]);
        $length = (new LengthCheck($lengthConfig))->check($this->request($fields));
        self::assertSame(30, $length->score, 'only the comment (60 chars) exceeds length.max=50');

        $lengthOnlyMessage = new Config(['length' => ['max' => 50, 'fields' => ['message']]]);
        self::assertSame(0, (new LengthCheck($lengthOnlyMessage))->check($this->request($fields))->score);

        $repetitionExcluded = new Config(['repetition' => ['exclude' => ['comment']]]);
        self::assertSame(0, (new RepetitionCheck($repetitionExcluded))->check($this->request($fields))->score);

        $repetitionDefault = (new RepetitionCheck(new Config()))->check($this->request($fields));
        self::assertGreaterThan(0, $repetitionDefault->score);

        $repetitionFields = new Config(['repetition' => ['fields' => ['message']]]);
        self::assertSame(0, (new RepetitionCheck($repetitionFields))->check($this->request($fields))->score);
    }

    public function testSecurityChecksIgnorePerCheckSelection(): void
    {
        $config = new Config([
            'xss' => ['enabled' => true],
            'links' => ['exclude' => ['comment']],
        ]);

        $outcome = (new XssCheck($config))->check($this->request([
            'comment' => '<script>alert(1)</script>',
            'message' => 'Нужна помощь',
        ]));

        self::assertSame(CheckStatus::SPAM, $outcome->status, 'XSS inspects every field regardless of links.exclude');
    }
}
