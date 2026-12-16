<?php

declare(strict_types=1);

namespace FormSpamChecker\Tests\Integration;

use FormSpamChecker\Config;
use FormSpamChecker\Integration\FormGuard;
use FormSpamChecker\Integration\SiteConfig;
use FormSpamChecker\Integration\WafGuard;
use FormSpamChecker\Tests\Support\TempDirTestCase;

/**
 * Host aliases (`site`, `aliases`, `hosts`) in the shared guards.
 */
final class SiteAliasTest extends TempDirTestCase
{
    private function writeSite(string $dir, string $file, string $site, array $aliases = [], array $hosts = [], string $mode = 'enforce'): void
    {
        $config = [
            'site' => $site,
            'mode' => $mode,
            'form' => 'feedback',
            'aliases' => $aliases,
            'hosts' => $hosts,
            'config' => [
                'storage' => ['driver' => 'memory'],
                'log' => ['enabled' => false],
                'rejected' => ['enabled' => false],
                'waf' => ['enabled' => true, 'mode' => 'block'],
            ],
        ];

        file_put_contents($dir . '/' . $file, "<?php return " . var_export($config, true) . ";\n");
    }

    public function testAliasHostUsesTheCanonicalSiteConfig(): void
    {
        $dir = $this->tempDir();
        $this->writeSite($dir, 'example.php', 'example.ru', ['www.example.ru'], ['form.example.ru']);

        $guard = FormGuard::boot('www.example.ru', $dir);
        self::assertSame('enforce', $guard->mode(), 'alias host is protected, not silently off');
        self::assertSame('example.ru', $guard->site(), 'canonical site comes from the config');
        self::assertSame('feedback', $guard->formId());

        $byHosts = FormGuard::boot('FORM.Example.RU:8080', $dir);
        self::assertSame('enforce', $byHosts->mode(), 'hosts list matches case-insensitively and ignores the port');
        self::assertSame('example.ru', $byHosts->site());
    }

    public function testDefaultStorageAndLogPathsUseTheCanonicalSite(): void
    {
        $dir = $this->tempDir();
        file_put_contents($dir . '/example.php', "<?php return [\n"
            . "    'site' => 'example.ru',\n"
            . "    'mode' => 'enforce',\n"
            . "    'aliases' => ['www.example.ru'],\n"
            . "];\n");

        $guard = FormGuard::boot('www.example.ru', $dir);
        $storage = $guard->config()->storagePath();
        $log = $guard->config()->string('log.path');

        self::assertStringEndsWith('sites' . DIRECTORY_SEPARATOR . 'example.ru', $storage);
        self::assertStringEndsWith('example.ru.jsonl', $log, 'the log follows the canonical site, not the alias host');
    }

    public function testWafGuardResolvesTheSameAlias(): void
    {
        $dir = $this->tempDir();
        $this->writeSite($dir, 'example.php', 'example.ru', ['www.example.ru']);

        $waf = WafGuard::boot('www.example.ru', $dir);
        self::assertTrue($waf->enabled(), 'WAF is enabled through the alias');
        self::assertSame('example.ru', $waf->site());
        self::assertTrue($waf->config()->bool('waf.enabled', false));
    }

    public function testExplicitFileHasPriorityOverAlias(): void
    {
        $dir = $this->tempDir();
        $this->writeSite($dir, 'example.php', 'example.ru', ['www.example.ru'], [], 'enforce');
        $this->writeSite($dir, 'www.example.ru.php', 'www.example.ru', [], [], 'shadow');

        $guard = FormGuard::boot('www.example.ru', $dir);

        self::assertSame('shadow', $guard->mode(), 'the explicit www.example.ru.php wins');
        self::assertSame('www.example.ru', $guard->site());
    }

    public function testCanonicalSiteNameMatchesConfigWithAnotherFileName(): void
    {
        $dir = $this->tempDir();
        $this->writeSite($dir, 'main.php', 'example.ru');

        $guard = FormGuard::boot('example.ru', $dir);

        self::assertSame('enforce', $guard->mode());
        self::assertSame('example.ru', $guard->site());

        $located = SiteConfig::locate('example.ru', $dir);
        self::assertNotNull($located);
        self::assertSame('site', $located['source']);
        self::assertSame('main.php', basename($located['file']));
    }

    public function testLocateSourcesAndFallback(): void
    {
        $dir = $this->tempDir();
        $this->writeSite($dir, 'example.php', 'example.ru', ['www.example.ru']);
        file_put_contents($dir . '/default.php', "<?php return ['site' => 'default', 'mode' => 'shadow'];\n");

        $direct = SiteConfig::locate('example.ru', $dir);
        self::assertNotNull($direct);
        self::assertSame('site', $direct['source'], 'example.php is found through its canonical site');

        $alias = SiteConfig::locate('www.example.ru', $dir);
        self::assertNotNull($alias);
        self::assertSame('alias', $alias['source']);

        $www = $this->tempDir();
        file_put_contents($www . '/www.example.ru.php', "<?php return ['site' => 'www.example.ru', 'mode' => 'shadow'];\n");
        $directWww = SiteConfig::locate('www.example.ru', $www);
        self::assertNotNull($directWww);
        self::assertSame('direct', $directWww['source'], 'explicit <host>.php');

        $fallback = SiteConfig::locate('unknown.example', $dir);
        self::assertNotNull($fallback);
        self::assertSame('default', $fallback['source']);
        self::assertSame('shadow', FormGuard::boot('unknown.example', $dir)->mode());

        $empty = $this->tempDir();
        self::assertNull(SiteConfig::locate('nobody.example', $empty));
        self::assertSame('off', FormGuard::boot('nobody.example', $empty)->mode());
    }

    public function testConfigFromFileUnwrapsSiteConfigWithAliasesOnly(): void
    {
        $dir = $this->tempDir();
        file_put_contents($dir . '/aliases-only.php', "<?php return ['aliases' => ['www.example.ru'], 'config' => ['links' => ['max' => 7]]];\n");

        $config = Config::fromFile($dir . '/aliases-only.php');

        self::assertSame(7, $config->int('links.max', 0));
    }
}
