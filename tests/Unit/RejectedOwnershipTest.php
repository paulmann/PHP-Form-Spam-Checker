<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Unit;

use FormSpamChecker\Cli\RejectedFormsCommand;
use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Data\Verdict;
use FormSpamChecker\Integration\RejectedStore;
use FormSpamChecker\Status;
use FormSpamChecker\Support\FileOwner;
use FormSpamChecker\Tests\Support\TempDirTestCase;
use InvalidArgumentException;

/**
 * Registry ownership: root-run CLI must not leave root-owned records unreadable
 * by the site's PHP user. Rewritten records keep uid/gid/mode, new files take
 * the directory owner, and --owner overrides it (POSIX).
 */
final class RejectedOwnershipTest extends TempDirTestCase
{
    private function verdict(): Verdict
    {
        return new Verdict(Status::Spam, 60, [
            CheckOutcome::suspicious('language', 60, '1 name field(s) contain no Cyrillic letters'),
        ]);
    }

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

    /**
     * @return array{0: Config, 1: string, 2: RejectedStore}
     */
    private function registry(string $root, ?array $owner = null): array
    {
        $registry = $root . DIRECTORY_SEPARATOR . 'rejected' . DIRECTORY_SEPARATOR . 'example.ru';
        $config = new Config([
            'storage' => ['driver' => 'file', 'path' => $root . DIRECTORY_SEPARATOR . 'sites' . DIRECTORY_SEPARATOR . 'example.ru'],
            'log' => ['enabled' => false],
            'rejected' => ['enabled' => true, 'path' => $registry, 'store_files' => true],
        ]);

        return [$config, $registry, new RejectedStore($config, 'example.ru', $registry, $owner)];
    }

    /**
     * @param  array<string, mixed>      $files
     * @return array<string, mixed>|null
     */
    private function capture(Config $config, array $files = []): ?array
    {
        return RejectedStore::capture(
            $this->request(),
            $config,
            $this->verdict(),
            'example.ru',
            'feedback',
            RejectedStore::REASON_SPAM,
            ['HTTP_HOST' => 'example.ru', 'REQUEST_URI' => '/feedback.php'],
            $files,
        );
    }

    public function testNewRecordAndDirectoriesTakeTheParentOwner(): void
    {
        $root = $this->tempDir();
        [$config, $registry, $store] = $this->registry($root);

        $record = $this->capture($config);
        self::assertIsArray($record);
        self::assertSame('new', $record['status']);

        $file = $registry . DIRECTORY_SEPARATOR . $record['id'] . '.json';
        self::assertFileExists($file);

        $rootOwner = FileOwner::stat($root);
        $registryOwner = FileOwner::stat($registry);
        $fileOwner = FileOwner::stat($file);
        $recordOwner = $store->find((string) $record['id']) !== null;

        self::assertNotNull($rootOwner);
        self::assertNotNull($registryOwner);
        self::assertNotNull($fileOwner);
        self::assertTrue($recordOwner);

        self::assertSame($rootOwner['uid'], $registryOwner['uid'], 'new registry directory inherits the parent owner');
        self::assertSame($rootOwner['gid'], $registryOwner['gid']);
        self::assertSame($registryOwner['uid'], $fileOwner['uid'], 'new record inherits the registry directory owner');
        self::assertSame($registryOwner['gid'], $fileOwner['gid']);

        if (DIRECTORY_SEPARATOR === '/') {
            self::assertSame(0600, $fileOwner['mode']);
            self::assertSame(0700, $registryOwner['mode']);
        }
    }

    public function testRewrittenRecordKeepsItsOwnerAndMode(): void
    {
        $root = $this->tempDir();
        [$config, $registry, $store] = $this->registry($root);

        $record = $this->capture($config);
        self::assertIsArray($record);
        $id = (string) $record['id'];
        $file = $registry . DIRECTORY_SEPARATOR . $id . '.json';

        if (DIRECTORY_SEPARATOR === '/') {
            chmod($file, 0640);
        }

        $before = FileOwner::stat($file);
        self::assertNotNull($before);

        $store = new RejectedStore($config, 'example.ru', $registry);
        self::assertTrue($store->ignore($id, 'false positive'));

        $after = FileOwner::stat($file);
        self::assertNotNull($after);
        self::assertSame($before['uid'], $after['uid']);
        self::assertSame($before['gid'], $after['gid']);

        if (DIRECTORY_SEPARATOR === '/') {
            self::assertSame(0640, $after['mode'], 'a rewritten record keeps its permission bits');
        }

        $updated = $store->find($id);
        self::assertIsArray($updated);
        self::assertSame('ignored', $updated['status']);
    }

    public function testStoredUploadInheritsTheRegistryOwner(): void
    {
        $root = $this->tempDir();
        [$config, $registry] = $this->registry($root);
        $upload = $root . DIRECTORY_SEPARATOR . 'upload.bin';
        file_put_contents($upload, 'DATA');

        $record = $this->capture($config, [
            'document' => [
                'name' => 'scan.pdf',
                'type' => 'application/pdf',
                'tmp_name' => $upload,
                'error' => UPLOAD_ERR_OK,
                'size' => 4,
            ],
        ]);

        self::assertIsArray($record);
        $storedPath = $record['payload']['files'][0]['stored_path'] ?? null;
        self::assertIsString($storedPath);

        $storedFile = $registry . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $storedPath);
        self::assertFileExists($storedFile);

        $registryOwner = FileOwner::stat($registry);
        $storedOwner = FileOwner::stat($storedFile);
        self::assertNotNull($registryOwner);
        self::assertNotNull($storedOwner);
        self::assertSame($registryOwner['uid'], $storedOwner['uid']);
        self::assertSame($registryOwner['gid'], $storedOwner['gid']);
    }

    public function testExplicitOwnerOverridesTheDirectoryOwner(): void
    {
        $root = $this->tempDir();
        [$config, $registry] = $this->registry($root, ['uid' => 4242, 'gid' => 4343]);
        $store = new RejectedStore($config, 'example.ru', $registry, ['uid' => 4242, 'gid' => 4343]);

        $record = RejectedStore::capture(
            $this->request(),
            $config,
            $this->verdict(),
            'example.ru',
            'feedback',
        );
        self::assertIsArray($record);
        self::assertNotNull($store->find((string) $record['id']));
        self::assertTrue($store->ignore((string) $record['id'], 'explicit owner rewrite'));

        if (DIRECTORY_SEPARATOR === '/' && FileOwner::supported() && posix_geteuid() === 0) {
            $file = $registry . DIRECTORY_SEPARATOR . $record['id'] . '.json';
            $owner = FileOwner::stat($file);
            self::assertNotNull($owner);
            self::assertSame(4242, $owner['uid']);
            self::assertSame(4343, $owner['gid']);
        }
    }

    public function testOwnerSpecParsing(): void
    {
        if (!\function_exists('posix_getpwnam')) {
            $this->expectException(InvalidArgumentException::class);
            $this->expectExceptionMessage('POSIX systems only');
            FileOwner::parse('root');

            return;
        }

        $account = posix_getpwuid(posix_geteuid());
        self::assertIsArray($account);
        $name = $account['name'];
        $uid = $account['uid'];
        $gid = $account['gid'];

        self::assertSame(['uid' => $uid, 'gid' => $gid], FileOwner::parse($name));
        self::assertSame(['uid' => $uid, 'gid' => $gid], FileOwner::parse((string) $uid));
        self::assertSame(['uid' => $uid, 'gid' => 12345], FileOwner::parse($name . ':12345'));
        self::assertSame(['uid' => $uid, 'gid' => 12345], FileOwner::parse($uid . ':12345'));

        try {
            FileOwner::parse('no-such-user-' . bin2hex(random_bytes(4)));
            self::fail('unknown user must be rejected');
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString('unknown user', $exception->getMessage());
        }

        try {
            FileOwner::parse($name . ':no-such-group-' . bin2hex(random_bytes(4)));
            self::fail('unknown group must be rejected');
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString('unknown group', $exception->getMessage());
        }

        try {
            FileOwner::parse('');
            self::fail('empty owner must be rejected');
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString('user or user:group', $exception->getMessage());
        }
    }

    public function testCliOwnerOption(): void
    {
        $root = $this->tempDir();
        [$config, $registry] = $this->registry($root);
        $this->capture($config);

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

        $args = ['rejected-forms', 'list', '--path=' . $root . DIRECTORY_SEPARATOR . 'rejected', '--owner=bogus-user-' . bin2hex(random_bytes(4))];

        if (!\function_exists('posix_getpwnam')) {
            $code = $command->run($args);
            self::assertSame(RejectedFormsCommand::EXIT_USAGE, $code);
            self::assertStringContainsString('POSIX systems only', $err);

            return;
        }

        $account = posix_getpwuid(posix_geteuid());
        self::assertIsArray($account);

        $invalid = $command->run($args);
        self::assertSame(RejectedFormsCommand::EXIT_USAGE, $invalid);
        self::assertStringContainsString('unknown user', $err);

        $ok = $command->run(['rejected-forms', 'list', '--path=' . $root . DIRECTORY_SEPARATOR . 'rejected', '--owner=' . $account['name'], '--json']);
        self::assertSame(RejectedFormsCommand::EXIT_OK, $ok, $err);
        self::assertStringContainsString('"form"', $out);
    }
}
