<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\Tests\Unit\Middleware;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\RequestFactory;
use TYPO3\CMS\Core\Http\Response;
use TYPO3\CMS\Core\Http\ResponseFactory;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Routing\PageArguments;
use TYPO3\CMS\Core\Settings\Settings;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\Entity\SiteSettings;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\Middleware\FormMiddleware;
use Xima\XmFormcycle\Service\FormcycleServiceFactory;

class FormMiddlewareTest extends UnitTestCase
{
    public static function invalidFormIds(): array
    {
        return [
            'path traversal' => ['../../other-endpoint'],
            'appended query' => ['1405?injected=1'],
            'text' => ['abc'],
            'zero' => ['0'],
            'negative' => ['-1'],
            'empty' => [''],
            'list' => [['1405']],
            'decimal' => ['1.5'],
            'exponent' => ['1e3'],
        ];
    }

    #[Test]
    #[DataProvider('invalidFormIds')]
    public function anInvalidFormIdIsRejectedWithoutAskingFormcycle(string|array $formId): void
    {
        // reading the Formcycle settings of the site is the first step of every request to it
        $site = $this->createMock(Site::class);
        $site->expects(self::never())->method('getSettings');

        self::assertSame(400, $this->answer($formId, $site)->getStatusCode());
    }

    #[Test]
    public function aNumericFormIdIsPassedToFormcycle(): void
    {
        $site = self::createStub(Site::class);
        $site->method('getSettings')->willReturn(SiteSettings::create(new Settings([
            'formcycle.clientId' => '1',
            'formcycle.url' => 'https://example.com/formcycle/',
        ])));
        $requestFactory = $this->createMock(RequestFactory::class);
        $requestFactory->expects(self::once())->method('request')
            ->with(self::stringStartsWith('https://example.com/formcycle/form/provide/1405?'))
            ->willReturn(new Response());
        GeneralUtility::addInstance(RequestFactory::class, $requestFactory);

        self::assertSame(200, $this->answer('1405', $site)->getStatusCode());
    }

    private function answer(string|array $formId, Site $site): ResponseInterface
    {
        $factory = new FormcycleServiceFactory(
            self::createStub(FrontendInterface::class),
            self::createStub(ConnectionPool::class)
        );
        $request = (new ServerRequest('https://example.org/'))
            ->withQueryParams(['formId' => $formId])
            ->withAttribute('routing', new PageArguments(1, '1464705954', []))
            ->withAttribute('site', $site);

        return (new FormMiddleware($factory, new ResponseFactory()))->process(
            $request,
            self::createStub(RequestHandlerInterface::class)
        );
    }
}
