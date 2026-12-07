<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\Tests\Unit\Dto;

use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Http\Uri;
use TYPO3\CMS\Core\Site\Entity\SiteLanguage;
use TYPO3\CMS\Frontend\ContentObject\ContentObjectRenderer;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\Dto\ElementSettings;

class ElementSettingsLanguageTest extends UnitTestCase
{
    #[Test]
    public function theLanguageOfThePageIsKeptAsLocaleAndAsId(): void
    {
        $language = new SiteLanguage(1, 'en_GB.UTF-8', new Uri('/en/'), []);

        $request = self::createStub(ServerRequestInterface::class);
        $request->method('getAttribute')->willReturnMap([['language', null, $language]]);

        $contentObject = self::createStub(ContentObjectRenderer::class);
        $contentObject->method('getRequest')->willReturn($request);

        $settings = ElementSettings::createFromContentElement($contentObject);

        self::assertSame(1, $settings->languageId);
        self::assertSame((string)$language->getLocale(), $settings->language);
    }
}
