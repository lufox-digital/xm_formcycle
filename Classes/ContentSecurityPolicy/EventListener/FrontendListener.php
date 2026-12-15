<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\ContentSecurityPolicy\EventListener;

use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Event\PolicyMutatedEvent;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Policy;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceKeyword;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceScheme;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\UriValue;
use Xima\XmFormcycle\ContentSecurityPolicy\InlineCodePolicy;
use Xima\XmFormcycle\ContentSecurityPolicy\RenderedIntegrationModes;
use Xima\XmFormcycle\Dto\IntegrationMode;

/**
 * Relaxes the frontend policy only for the integration modes rendered on the current page:
 * iFrame needs the formcycle server as frame source. Integrated and AJAX forms are formcycle HTML with inline
 * scripts and styles, which need 'unsafe-inline'; browsers ignore it next to a nonce or 'strict-dynamic', so these
 * are removed from the two directives.
 *
 * With the strict setting the policy of the site stays strict instead. The data processor gives the inline code
 * of an integrated form the nonce or hash, so the listener adds only 'self', the formcycle server and
 * 'unsafe-hashes' for the event handlers.
 */
final readonly class FrontendListener
{
    public function __construct(private RenderedIntegrationModes $renderedIntegrationModes)
    {
    }

    public function __invoke(PolicyMutatedEvent $event): void
    {
        if ($event->scope->type->isBackend()) {
            return;
        }

        $formcycleUrl = (string)($event->scope->site?->getSettings()->get('formcycle.url') ?? '');
        if ($formcycleUrl === '') {
            return;
        }
        $formcycleUri = new UriValue($formcycleUrl);
        $strict = (bool)$event->scope->site?->getSettings()->get('formcycle.strictContentSecurityPolicy') && InlineCodePolicy::isSupported();
        $policy = $event->getCurrentPolicy();

        if ($this->renderedIntegrationModes->contains(IntegrationMode::Iframe)) {
            $policy = $policy->extend(Directive::FrameSrc, $formcycleUri);
        }

        if ($this->renderedIntegrationModes->contains(IntegrationMode::Integrated, IntegrationMode::AjaxTypo3, IntegrationMode::AjaxFormcycle)) {
            $policy = $policy
                ->extend(Directive::ConnectSrc, $formcycleUri)
                ->extend(Directive::ImgSrc, $formcycleUri)
                ->extend(Directive::StyleSrc, $formcycleUri)
                ->extend(Directive::FontSrc, $formcycleUri, SourceScheme::data);

            $policy = $strict ? $this->keepStrict($policy, $formcycleUri) : $this->allowUnsafeInline($policy, $formcycleUri);
        }

        $event->setCurrentPolicy($policy);
    }

    private function allowUnsafeInline(Policy $policy, UriValue $formcycleUri): Policy
    {
        return $policy
            ->extend(Directive::ScriptSrc, SourceKeyword::self, SourceKeyword::unsafeInline)
            ->reduce(Directive::ScriptSrc, SourceKeyword::nonceProxy, SourceKeyword::strictDynamic)
            ->extend(Directive::StyleSrcElem, SourceKeyword::self, SourceKeyword::unsafeInline, $formcycleUri)
            ->reduce(Directive::StyleSrcElem, SourceKeyword::nonceProxy);
    }

    /**
     * Append keeps the attribute directive from inheriting the sources of script-src, the hashes of the event
     * handlers are added to it while the form renders.
     */
    private function keepStrict(Policy $policy, UriValue $formcycleUri): Policy
    {
        return $policy
            ->extend(Directive::ScriptSrc, SourceKeyword::self)
            ->extend(Directive::StyleSrcElem, SourceKeyword::self, $formcycleUri)
            ->append(Directive::ScriptSrcAttr, SourceKeyword::unsafeHashes);
    }
}
