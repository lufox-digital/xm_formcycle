<?php

namespace Xima\XmFormcycle\Tests\Unit\DataProcessing;

use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Log\NullLogger;
use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\RequestFactory;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Page\ResourceHashCollection;
use TYPO3\CMS\Core\Routing\PageArguments;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Configuration\Behavior;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\ConsumableNonce;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\DirectiveHashCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\HashValue;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Middleware\PolicyBag;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Scope;
use TYPO3\CMS\Core\Settings\Settings;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\Entity\SiteSettings;
use TYPO3\CMS\Core\Site\SiteFinder;
use TYPO3\CMS\Core\SystemResource\SystemResourceFactory;
use TYPO3\CMS\Core\Type\Map;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Frontend\ContentObject\ContentObjectRenderer;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\ContentSecurityPolicy\InlineCodePolicy;
use Xima\XmFormcycle\DataProcessing\IntegratedProcessor;
use Xima\XmFormcycle\Service\FormcycleServiceFactory;

class IntegratedProcessorTest extends UnitTestCase
{
    protected bool $resetSingletonInstances = true;

    #[Test]
    public function theFetchedFormHtmlPassesThroughTheInlineCodePolicyOfTheRequest(): void
    {
        [$result, $policyBag] = $this->render(0, self::createStub(PageRenderer::class));

        self::assertSame(
            '<a onclick="go()">x</a><script nonce="' . $policyBag->nonce->value . '">y()</script>',
            $result['form']['html']
        );
        $collections = $policyBag->directiveHashCollection->asMutationCollections();
        self::assertCount(1, $collections);
        self::assertSame(Directive::ScriptSrcAttr, $collections[0]->mutations[0]->directive);
        self::assertEquals([HashValue::hash('go()')], $collections[0]->mutations[0]->sources);
    }

    #[Test]
    public function theNonceForRuntimeEvaluatedExpressionsLoadsRightAfterTheFormcycleJquery(): void
    {
        $files = [];
        $pageRenderer = self::createStub(PageRenderer::class);
        $pageRenderer->method('addJsFile')->willReturnCallback(static function (string $file) use (&$files): void {
            $files[] = $file;
        });

        $this->render(1, $pageRenderer);

        self::assertSame(
            [
                'EXT:xm_formcycle/Resources/Public/JavaScript/Frontend/jquery.min.js',
                'EXT:xm_formcycle/Resources/Public/JavaScript/Frontend/jquery-nonce.js',
            ],
            $files
        );
    }

    #[Test]
    public function noScriptIsAddedWhenTheFormcycleJqueryIsNotLoaded(): void
    {
        $pageRenderer = self::createMock(PageRenderer::class);
        $pageRenderer->expects(self::never())->method('addJsFile');

        $this->render(0, $pageRenderer);
    }

    /**
     * @return array{array<string, mixed>, PolicyBag}
     */
    private function render(int $loadFormcycleJquery, PageRenderer $pageRenderer): array
    {
        $policyBag = new PolicyBag(
            Scope::frontend(),
            new Map(),
            new Behavior(),
            new ConsumableNonce(),
            new DirectiveHashCollection(new ResourceHashCollection(
                new NullLogger(),
                self::createStub(SystemResourceFactory::class),
                self::createStub(FrontendInterface::class)
            ))
        );

        $site = self::createStub(Site::class);
        $site->method('getSettings')->willReturn(SiteSettings::create(new Settings([
            'formcycle.clientId' => '1',
            'formcycle.url' => 'https://forms.example.org/formcycle/',
            'formcycle.defaultIntegrationMode' => 'integrated',
        ])));
        $siteFinder = self::createStub(SiteFinder::class);
        $siteFinder->method('getSiteByPageId')->willReturn($site);
        GeneralUtility::addInstance(SiteFinder::class, $siteFinder);

        $body = self::createStub(StreamInterface::class);
        $body->method('getContents')->willReturn('<a onclick="go()">x</a><script>y()</script>');
        $response = self::createStub(ResponseInterface::class);
        $response->method('getBody')->willReturn($body);
        $requestFactory = self::createStub(RequestFactory::class);
        $requestFactory->method('request')->willReturn($response);
        GeneralUtility::addInstance(RequestFactory::class, $requestFactory);

        GeneralUtility::setSingletonInstance(PageRenderer::class, $pageRenderer);

        $request = self::createStub(ServerRequestInterface::class);
        $request->method('getAttribute')->willReturnMap([
            ['routing', null, new PageArguments(1, '0', [])],
            ['csp.policyBag', null, $policyBag],
        ]);
        $contentObject = self::createStub(ContentObjectRenderer::class);
        $contentObject->method('getRequest')->willReturn($request);
        $contentObject->data = [
            'pid' => 1,
            'tx_xmformcycle_form_id' => '1405',
            'tx_xmformcycle_is_jquery' => $loadFormcycleJquery,
            'tx_xmformcycle_is_jquery_ui' => 0,
        ];

        $processor = new IntegratedProcessor(
            new FormcycleServiceFactory(
                self::createStub(FrontendInterface::class),
                self::createStub(ConnectionPool::class)
            ),
            new InlineCodePolicy()
        );

        return [$processor->process($contentObject, [], [], []), $policyBag];
    }
}
