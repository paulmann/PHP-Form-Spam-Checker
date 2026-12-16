<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\Integration\FormGuard;
use FormSpamChecker\Status;
use FormSpamChecker\Tests\Support\TempDirTestCase;

/**
 * response=redirect for non-JS forms: a blocked submission is answered with a
 * 3xx Location instead of the built-in HTML page.
 */
final class GuardRedirectTest extends TempDirTestCase
{
    /**
     * @param array<string, mixed> $extra
     */
    private function guard(array $extra): FormGuard
    {
        $dir = $this->tempDir();
        $config = $extra + [
            'site' => 'example.ru',
            'mode' => 'enforce',
            'form' => 'feedback',
            'response' => 'redirect',
            'match' => [],
            'skip' => [],
            'config' => [
                'storage' => ['driver' => 'memory'],
                'log' => ['enabled' => false],
                'rejected' => ['enabled' => false],
            ],
        ];

        file_put_contents($dir . '/example.ru.php', '<?php return ' . var_export($config, true) . ";\n");

        return FormGuard::boot('example.ru', $dir);
    }

    private function verdict(): Verdict
    {
        return new Verdict(Status::Spam, 60, [
            CheckOutcome::suspicious('language', 60, '1 name field(s) contain no Cyrillic letters'),
        ]);
    }

    public function testRedirectWithQueryAndFlag(): void
    {
        $guard = $this->guard([
            'redirect' => ['location' => '/?invalid=1#feedback', 'status' => 303, 'flag' => 'spam'],
        ]);

        $response = $guard->buildResponse($this->verdict(), ['REQUEST_URI' => '/feedback.php']);

        self::assertSame(303, $response['status']);
        self::assertSame('/?invalid=1&spam=1#feedback', $response['headers']['Location']);
        self::assertSame('blocked', $response['headers']['X-Spam-Guard']);
        self::assertSame('no-store', $response['headers']['Cache-Control']);
        self::assertSame('', $response['body']);
    }

    public function testRedirectWithoutFlagKeepsLocationAsIs(): void
    {
        $guard = $this->guard([
            'redirect' => ['location' => '/?invalid=1#feedback', 'status' => 303],
        ]);

        $response = $guard->buildResponse($this->verdict());

        self::assertSame(303, $response['status']);
        self::assertSame('/?invalid=1#feedback', $response['headers']['Location']);
    }

    public function testRedirectAppendsFirstQueryParameter(): void
    {
        $guard = $this->guard([
            'redirect' => ['location' => '/form', 'status' => 302, 'flag' => 'rejected'],
        ]);

        $response = $guard->buildResponse($this->verdict());

        self::assertSame(302, $response['status']);
        self::assertSame('/form?rejected=1', $response['headers']['Location']);
    }

    public function testInvalidStatusFallsBackTo303(): void
    {
        $guard = $this->guard([
            'redirect' => ['location' => '/?invalid=1', 'status' => 200, 'flag' => 'spam'],
        ]);

        $response = $guard->buildResponse($this->verdict());

        self::assertSame(303, $response['status']);
        self::assertSame('/?invalid=1&spam=1', $response['headers']['Location']);
    }

    public function testNonLocalLocationFallsBackToHtmlPage(): void
    {
        $guard = $this->guard([
            'redirect' => ['location' => 'https://evil.example/steal', 'status' => 303],
        ]);

        $response = $guard->buildResponse($this->verdict());

        self::assertSame(400, $response['status']);
        self::assertStringContainsString('text/html', $response['headers']['Content-Type'] ?? '');
        self::assertArrayNotHasKey('Location', $response['headers']);

        $protocolRelative = $this->guard([
            'site' => 'second.example',
            'redirect' => ['location' => '//evil.example', 'status' => 303],
        ]);
        $second = $protocolRelative->buildResponse($this->verdict());
        self::assertSame(400, $second['status']);
        self::assertArrayNotHasKey('Location', $second['headers']);
    }

    public function testMissingRedirectSectionFallsBackToHtmlPage(): void
    {
        $guard = $this->guard([]);

        $response = $guard->buildResponse($this->verdict());

        self::assertSame(400, $response['status']);
        self::assertStringContainsString('text/html', $response['headers']['Content-Type'] ?? '');
    }
}
