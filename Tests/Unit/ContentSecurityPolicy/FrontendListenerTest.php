<?php

namespace Xima\XmFormcycle\Tests\Unit\ContentSecurityPolicy;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Event\PolicyMutatedEvent;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Policy;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Scope;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceKeyword;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\UriValue;
use TYPO3\CMS\Core\Settings\Settings;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\Entity\SiteSettings;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\ContentSecurityPolicy\EventListener\FrontendListener;

class FrontendListenerTest extends UnitTestCase
{
    private const FORMCYCLE_URL = 'https://forms.example.org/formcycle/';

    protected function setUp(): void
    {
        parent::setUp();
        Scope::reset();
    }

    /**
     * @return array<string, array{Directive}>
     */
    public static function directivesThatNeedTheFormcycleServerProvider(): array
    {
        return [
            'connections of the form scripts' => [Directive::ConnectSrc],
            'iframe mode' => [Directive::FrameSrc],
            'stylesheets' => [Directive::StyleSrc],
            'style elements' => [Directive::StyleSrcElem],
            'fonts' => [Directive::FontSrc],
            'logo and icons of the form' => [Directive::ImgSrc],
        ];
    }

    #[Test]
    #[DataProvider('directivesThatNeedTheFormcycleServerProvider')]
    public function theFormcycleServerIsAllowedForTheResourcesOfTheForm(Directive $directive): void
    {
        $event = $this->invokeListener(self::FORMCYCLE_URL);

        $sources = $event->getCurrentPolicy()->get($directive)->sources;

        self::assertContainsEquals(new UriValue(self::FORMCYCLE_URL), $sources);
    }

    #[Test]
    public function theSitePolicyStaysAsItIsWithoutAFormcycleServer(): void
    {
        $event = $this->invokeListener('');

        self::assertFalse($event->getCurrentPolicy()->has(Directive::ImgSrc));
    }

    private function invokeListener(string $formcycleUrl): PolicyMutatedEvent
    {
        $site = new Site('main', 1, [], SiteSettings::create(new Settings(['formcycle.url' => $formcycleUrl])));
        $policy = new Policy(SourceKeyword::self);
        $event = new PolicyMutatedEvent(Scope::frontendSite($site), null, $policy, $policy);

        (new FrontendListener())($event);

        return $event;
    }
}
