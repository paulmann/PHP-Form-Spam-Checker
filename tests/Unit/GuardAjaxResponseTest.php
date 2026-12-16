<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\Integration\FormGuard;
use FormSpamChecker\Integration\WafGuard;
use FormSpamChecker\Status;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use FormSpamChecker\Waf\WafFinding;
use FormSpamChecker\Waf\WafRequest;
use FormSpamChecker\Waf\WafVerdict;

/**
 * response=auto treats an AJAX request (X-Requested-With: XMLHttpRequest) as
 * JSON even when the Accept header says text/html.
 */
final class GuardAjaxResponseTest extends TempDirTestCase
{
    private function configDir(): string
    {
        $dir = $this->tempDir();

        file_put_contents($dir . '/example.ru.php', "<?php return [\n"
            . "    'site' => 'example.ru',\n"
            . "    'mode' => 'enforce',\n"
            . "    'form' => 'feedback',\n"
            . "    'response' => 'auto',\n"
            . "    'match' => [],\n"
            . "    'skip' => [],\n"
            . "    'config' => [\n"
            . "        'storage' => ['driver' => 'memory'],\n"
            . "        'log' => ['enabled' => false],\n"
            . "        'rejected' => ['enabled' => false],\n"
            . "        'waf' => ['enabled' => true, 'mode' => 'block'],\n"
            . "    ],\n"
            . "];\n");

        return $dir;
    }

    private function spamVerdict(): Verdict
    {
        return new Verdict(Status::Spam, 60, [
            CheckOutcome::suspicious('language', 60, '1 name field(s) contain no Cyrillic letters'),
        ]);
    }

    public function testFormGuardAutoTreatsXmlHttpRequestAsJson(): void
    {
        $guard = FormGuard::boot('example.ru', $this->configDir());
        $verdict = $this->spamVerdict();

        $ajax = $guard->buildResponse($verdict, [
            'HTTP_ACCEPT' => 'text/html,application/xhtml+xml',
            'REQUEST_URI' => '/feedback.php',
            'HTTP_X_REQUESTED_WITH' => 'XMLHttpRequest',
        ]);
        self::assertSame(400, $ajax['status']);
        self::assertStringContainsString('application/json', $ajax['headers']['Content-Type'] ?? '');
        self::assertStringContainsString('"error":"spam_detected"', $ajax['body']);

        $lowerCase = $guard->buildResponse($verdict, [
            'HTTP_ACCEPT' => 'text/html',
            'REQUEST_URI' => '/feedback.php',
            'HTTP_X_REQUESTED_WITH' => '  xmlhttprequest ',
        ]);
        self::assertStringContainsString('application/json', $lowerCase['headers']['Content-Type'] ?? '');

        $plain = $guard->buildResponse($verdict, [
            'HTTP_ACCEPT' => 'text/html',
            'REQUEST_URI' => '/feedback.php',
        ]);
        self::assertStringContainsString('text/html', $plain['headers']['Content-Type'] ?? '');
        self::assertStringContainsString('<p>', $plain['body']);

        $plainWrongValue = $guard->buildResponse($verdict, [
            'HTTP_ACCEPT' => 'text/html',
            'REQUEST_URI' => '/feedback.php',
            'HTTP_X_REQUESTED_WITH' => 'fetch',
        ]);
        self::assertStringContainsString('text/html', $plainWrongValue['headers']['Content-Type'] ?? '');
    }

    public function testWafGuardAutoTreatsXmlHttpRequestAsJson(): void
    {
        $guard = WafGuard::boot('example.ru', $this->configDir());
        $verdict = new WafVerdict(true, 80, [
            new WafFinding(rule: 'scanner', severity: 80, hard: true, reason: 'scanner User-Agent detected'),
        ], WafVerdict::STATUS_BLOCKED);

        $ajax = new WafRequest(
            method: 'POST',
            uri: '/feedback.php',
            ip: '203.0.113.5',
            headers: [
                'host' => 'example.ru',
                'accept' => 'text/html',
                'x-requested-with' => 'XMLHttpRequest',
                'content-type' => 'application/x-www-form-urlencoded',
            ],
        );

        $response = $guard->buildResponse($ajax, $verdict);
        self::assertSame(403, $response['status']);
        self::assertStringContainsString('application/json', $response['headers']['Content-Type'] ?? '');
        self::assertStringContainsString('"error":"waf_blocked"', $response['body']);

        $plain = new WafRequest(
            method: 'POST',
            uri: '/feedback.php',
            ip: '203.0.113.5',
            headers: [
                'host' => 'example.ru',
                'accept' => 'text/html',
                'content-type' => 'application/x-www-form-urlencoded',
            ],
        );

        $html = $guard->buildResponse($plain, $verdict);
        self::assertStringContainsString('text/html', $html['headers']['Content-Type'] ?? '');
        self::assertStringContainsString('<p>', $html['body']);
    }
}
