<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\Tests\Unit\DataProcessing;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Routing\PageArguments;
use TYPO3\CMS\Core\Settings\Settings;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\Entity\SiteSettings;
use TYPO3\CMS\Core\Site\SiteFinder;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Frontend\ContentObject\ContentObjectRenderer;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\DataProcessing\iFrameProcessor;
use Xima\XmFormcycle\Service\FormcycleServiceFactory;

class FormIdFromRequestTest extends UnitTestCase
{
    protected bool $resetSingletonInstances = true;

    public static function formIdArguments(): array
    {
        return [
            'a number replaces the id of the element' => ['1275', '1275'],
            'a path traversal is ignored' => ['../../other-endpoint', '42'],
            'an appended query is ignored' => ['1275?injected=1', '42'],
            'text is ignored' => ['abc', '42'],
            'a list is ignored' => [['1275'], '42'],
            'no argument keeps the id of the element' => [null, '42'],
        ];
    }

    #[Test]
    #[DataProvider('formIdArguments')]
    public function onlyANumericRequestArgumentSelectsAnotherForm(string|array|null $argument, string $expected): void
    {
        $site = self::createStub(Site::class);
        $site->method('getSettings')->willReturn(SiteSettings::create(new Settings([
            'formcycle.clientId' => '1',
            'formcycle.url' => 'https://example.com/formcycle/',
        ])));
        $siteFinder = self::createStub(SiteFinder::class);
        $siteFinder->method('getSiteByPageId')->willReturn($site);
        GeneralUtility::addInstance(SiteFinder::class, $siteFinder);
        GeneralUtility::setSingletonInstance(PageRenderer::class, self::createStub(PageRenderer::class));

        $routing = new PageArguments(1, '0', $argument === null ? [] : ['xfc_form' => $argument]);
        $request = self::createStub(ServerRequestInterface::class);
        $request->method('getAttribute')->willReturnMap([['routing', null, $routing]]);
        $contentObject = self::createStub(ContentObjectRenderer::class);
        $contentObject->method('getRequest')->willReturn($request);
        $contentObject->data = ['pid' => 1, 'tx_xmformcycle_form_id' => '42', 'tx_xmformcycle_integration_mode' => 4];

        $factory = new FormcycleServiceFactory(
            self::createStub(FrontendInterface::class),
            self::createStub(ConnectionPool::class)
        );

        $data = (new iFrameProcessor($factory))->process($contentObject, [], [], []);

        self::assertSame('/formcycle/form/provide/' . $expected, parse_url($data['iframe']['url'], PHP_URL_PATH));
    }
}
