<?php

namespace Xima\XmFormcycle\Tests\Unit\Service;

use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Domain\Repository\PageRepository;
use TYPO3\CMS\Core\Http\Uri;
use TYPO3\CMS\Core\Routing\RouterInterface;
use TYPO3\CMS\Core\Settings\Settings;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\Entity\SiteLanguage;
use TYPO3\CMS\Core\Site\Entity\SiteSettings;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\Dto\ElementSettings;
use Xima\XmFormcycle\Dto\IntegrationMode;
use Xima\XmFormcycle\Service\FormcycleServiceFactory;

class FormcycleServiceUrlTest extends UnitTestCase
{
    private \Xima\XmFormcycle\Service\FormcycleService $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $cache = self::createStub(FrontendInterface::class);

        $site = self::createStub(Site::class);
        $site->method('getSettings')->willReturn(
            SiteSettings::create(new Settings([
                'formcycle.clientId' => '1',
                'formcycle.url' => 'https://example.com/formcycle/',
                'formcycle.defaultIntegrationMode' => 'integrated',
            ]))
        );

        $router = self::createStub(RouterInterface::class);
        $router->method('generateUri')->willReturnCallback(
            static fn ($pageUid, array $parameters = []): Uri => new Uri(
                'https://example.org/' . $parameters['_language'] . '/' . $pageUid
            )
        );
        $site->method('getRouter')->willReturn($router);
        $german = new SiteLanguage(0, 'de_DE.UTF-8', new Uri('/'), []);
        $english = new SiteLanguage(1, 'en_GB.UTF-8', new Uri('/en/'), ['fallbackType' => 'strict']);
        $french = new SiteLanguage(2, 'fr_FR.UTF-8', new Uri('/fr/'), ['enabled' => false]);
        $site->method('getAllLanguages')->willReturn([0 => $german, 1 => $english, 2 => $french]);
        $site->method('getDefaultLanguage')->willReturn($german);

        $connectionPool = self::createStub(ConnectionPool::class);

        $factory = new FormcycleServiceFactory($cache, $connectionPool);
        $this->subject = $factory->createFromSite($site);
    }

    private function makeSettings(string $additionalParameters = ''): ElementSettings
    {
        $settings = new ElementSettings();
        $settings->formId = '42';
        $settings->additionalParameters = $additionalParameters;
        $settings->integrationMode = IntegrationMode::Ajax;
        $settings->language = 'de';
        return $settings;
    }

    public function testAdditionalParamAppearsInIframeUrl(): void
    {
        $url = $this->subject->getIframeUrl($this->makeSettings('sel_EmpfaengerLRA=4'));
        self::assertStringContainsString('sel_EmpfaengerLRA=4', $url);
    }

    public function testAdditionalParamAppearsInIntegratedUrl(): void
    {
        $url = $this->subject->getIntegratedFormUrl($this->makeSettings('sel_EmpfaengerLRA=4'));
        self::assertStringContainsString('sel_EmpfaengerLRA=4', $url);
    }

    public function testAdditionalParamAppearsInAjaxUrl(): void
    {
        $url = $this->subject->getAjaxUrl($this->makeSettings('sel_EmpfaengerLRA=4'));
        self::assertStringContainsString('sel_EmpfaengerLRA=4', $url);
    }

    public function testMultipleAdditionalParamsAppearInUrl(): void
    {
        $url = $this->subject->getIframeUrl($this->makeSettings('foo=bar&baz=qux'));
        self::assertStringContainsString('foo=bar', $url);
        self::assertStringContainsString('baz=qux', $url);
    }

    public function testSuccessAndErrorLinksUseTheLanguageOfThePage(): void
    {
        $this->addPageRepository(true);
        $this->addPageRepository(true);

        $settings = $this->makeSettings();
        $settings->language = 'en_GB.UTF-8';
        $settings->languageId = 1;
        $settings->successPid = 10;
        $settings->errorPid = 11;

        parse_str((string)parse_url($this->subject->getIntegratedFormUrl($settings), PHP_URL_QUERY), $query);

        self::assertSame('https://example.org/1/10', $query['xfc-pp-success-url']);
        self::assertSame('https://example.org/1/11', $query['xfc-pp-error-url']);
        self::assertSame('en_GB.UTF-8', $query['lang']);
    }

    public function testAPageWithoutTranslationIsLinkedInTheDefaultLanguage(): void
    {
        // the real suitability check runs, only the page record is given
        $GLOBALS['TYPO3_CONF_VARS']['FE']['hidePagesIfNotTranslatedByDefault'] = false;
        $pageRepository = $this->createPartialMock(PageRepository::class, ['getPage_noCheck']);
        $pageRepository->expects(self::once())->method('getPage_noCheck')->with(10)
            ->willReturn(['uid' => 10, 'sys_language_uid' => 0, 'l18n_cfg' => 0]);
        GeneralUtility::addInstance(PageRepository::class, $pageRepository);
        $settings = $this->makeSettings();
        $settings->languageId = 1;
        $settings->successPid = 10;

        parse_str((string)parse_url($this->subject->getIntegratedFormUrl($settings), PHP_URL_QUERY), $query);

        self::assertSame('https://example.org/0/10', $query['xfc-pp-success-url']);
    }

    public function testALanguageTheSiteDoesNotHaveIsLinkedInTheDefaultLanguage(): void
    {
        $settings = $this->makeSettings();
        $settings->languageId = 7;
        $settings->successPid = 10;

        parse_str((string)parse_url($this->subject->getIntegratedFormUrl($settings), PHP_URL_QUERY), $query);

        self::assertSame('https://example.org/0/10', $query['xfc-pp-success-url']);
    }

    public function testALanguageDisabledOnTheSiteIsLinkedInTheDefaultLanguage(): void
    {
        $settings = $this->makeSettings();
        $settings->languageId = 2;
        $settings->successPid = 10;

        parse_str((string)parse_url($this->subject->getIntegratedFormUrl($settings), PHP_URL_QUERY), $query);

        self::assertSame('https://example.org/0/10', $query['xfc-pp-success-url']);
    }

    private function addPageRepository(bool $suitableForLanguage): void
    {
        $pageRepository = self::createStub(PageRepository::class);
        $pageRepository->method('getPage_noCheck')->willReturn(['uid' => 10]);
        $pageRepository->method('isPageSuitableForLanguage')->willReturn($suitableForLanguage);
        GeneralUtility::addInstance(PageRepository::class, $pageRepository);
    }

    public function testEmptyAdditionalParamsDoNotCorruptUrl(): void
    {
        $url = $this->subject->getIframeUrl($this->makeSettings(''));
        self::assertStringContainsString('xfc-rp-inline=1', $url);
        // Empty additional parameters must not introduce a dangling or doubled separator.
        self::assertStringNotContainsString('&&', $url);
        self::assertStringEndsNotWith('&', $url);
    }
}
