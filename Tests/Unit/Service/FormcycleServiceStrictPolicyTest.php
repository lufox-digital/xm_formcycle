<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\Tests\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\RequestFactory;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\DirectiveHashCollection;
use TYPO3\CMS\Core\Settings\Settings;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\Entity\SiteSettings;
use TYPO3\CMS\Core\Site\SiteFinder;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\Service\FormcycleServiceFactory;

final class FormcycleServiceStrictPolicyTest extends UnitTestCase
{
    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function settingProvider(): iterable
    {
        yield 'setting on follows the collection for handler hashes of the installed TYPO3' => [['formcycle.strictContentSecurityPolicy' => true], class_exists(DirectiveHashCollection::class)];
        yield 'setting off' => [['formcycle.strictContentSecurityPolicy' => false], false];
        yield 'setting missing' => [[], false];
    }

    /**
     * @param array<string, mixed> $additionalSettings
     */
    #[DataProvider('settingProvider')]
    public function testStrictPolicyNeedsTheSettingAndASupportingTypo3(array $additionalSettings, bool $expected): void
    {
        $site = self::createStub(Site::class);
        $site->method('getSettings')->willReturn(SiteSettings::create(new Settings([
            'formcycle.clientId' => '1',
            'formcycle.url' => 'https://example.com/formcycle/',
            ...$additionalSettings,
        ])));
        $factory = new FormcycleServiceFactory(
            self::createStub(FrontendInterface::class),
            self::createStub(ConnectionPool::class),
            self::createStub(RequestFactory::class),
            self::createStub(SiteFinder::class),
        );

        self::assertSame($expected, $factory->createFromSite($site)->usesStrictContentSecurityPolicy());
    }
}
