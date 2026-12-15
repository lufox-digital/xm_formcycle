<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\Tests\Unit\ContentSecurityPolicy;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\NullLogger;
use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Page\ResourceHashCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Configuration\Behavior;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\ConsumableNonce;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\DirectiveHashCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\HashValue;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Middleware\PolicyBag;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Scope;
use TYPO3\CMS\Core\SystemResource\SystemResourceFactory;
use TYPO3\CMS\Core\Type\Map;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\ContentSecurityPolicy\InlineCodePolicy;

final class InlineCodePolicyTest extends UnitTestCase
{
    private function nonceFor(): \Closure
    {
        return static fn (string $tagName): string => strtolower($tagName) . '-nonce';
    }

    #[Test]
    public function inlineScriptsAndStylesGetTheNonceOfTheirKind(): void
    {
        $html = '<style>a{}</style><script type="text/javascript">x()</script>';

        self::assertSame(
            '<style nonce="style-nonce">a{}</style><script type="text/javascript" nonce="script-nonce">x()</script>',
            InlineCodePolicy::addNonce($html, $this->nonceFor())
        );
    }

    #[Test]
    public function scriptsWithSourceAndElementsWithNonceStayUntouched(): void
    {
        $html = '<script src="/a.js"></script><script nonce="x">y()</script><style nonce="z"></style>';

        self::assertSame($html, InlineCodePolicy::addNonce($html, $this->nonceFor()));
    }

    #[Test]
    public function aGreaterThanSignInsideAnAttributeDoesNotEndTheTag(): void
    {
        self::assertSame(
            '<script data-x="a>b" nonce="script-nonce">y()</script>',
            InlineCodePolicy::addNonce('<script data-x="a>b">y()</script>', $this->nonceFor())
        );
    }

    #[Test]
    public function eventHandlersAreFoundDecodedAndOnce(): void
    {
        $html = '<a onclick="return false;">x</a>'
            . '<input onchange=\'xm(this, "a")\' value="on=1">'
            . '<button class="b" onclick="return false;" onfocus="a &amp;&amp; b()">y</button>'
            . '<p title=" onclick=&quot;no&quot;">z</p>';

        self::assertSame(
            ['return false;', 'xm(this, "a")', 'a && b()'],
            InlineCodePolicy::findEventHandlers($html)
        );
    }

    #[Test]
    public function rewriteNoncesInlineElementsAndReportsEveryHandlerOnce(): void
    {
        $nonce = new ConsumableNonce();
        $reported = [];
        $html = '<a onclick="go()">x</a><button onclick="go()" onfocus="other()">y</button>'
            . '<script>y()</script><style>a{}</style><script src="/a.js"></script>';

        $result = InlineCodePolicy::rewrite(
            $html,
            $nonce,
            static function (string $handler) use (&$reported): void {
                $reported[] = $handler;
            }
        );

        self::assertSame(['go()', 'other()'], $reported);
        self::assertSame(
            '<a onclick="go()">x</a><button onclick="go()" onfocus="other()">y</button>'
            . '<script nonce="' . $nonce->value . '">y()</script>'
            . '<style nonce="' . $nonce->value . '">a{}</style><script src="/a.js"></script>',
            $result
        );
        self::assertSame(2, $nonce->countInline());
    }

    #[Test]
    public function rewriteLeavesADocumentWithoutInlineCodeUntouchedAndConsumesNothing(): void
    {
        $nonce = new ConsumableNonce();
        $html = '<p>text</p><script src="/a.js"></script>';

        self::assertSame($html, InlineCodePolicy::rewrite($html, $nonce, static function (): void {
            self::fail('no handler expected');
        }));
        self::assertSame(0, $nonce->countInline());
    }

    #[Test]
    public function aTagInsideTheTextOfAScriptIsNoElement(): void
    {
        self::assertSame(
            '<script nonce="script-nonce">var s = "<script>"; var t = "<style>";</script><p>x</p>',
            InlineCodePolicy::addNonce('<script>var s = "<script>"; var t = "<style>";</script><p>x</p>', $this->nonceFor())
        );
    }

    #[Test]
    public function aLongerTagNameIsNoScriptOrStyleElement(): void
    {
        $html = '<script-x>a</script-x><style-foo>b</style-foo><scriptx>';

        self::assertSame($html, InlineCodePolicy::addNonce($html, $this->nonceFor()));
    }

    #[Test]
    public function aScriptWithASlashSeparatedSourceGetsNoNonce(): void
    {
        $html = '<script/src=//cdn.example/x.js></script>';

        self::assertSame($html, InlineCodePolicy::addNonce($html, $this->nonceFor()));
    }

    #[Test]
    public function aQuotedValueIsNoAttributeName(): void
    {
        self::assertSame(
            '<script data-x="a src=b" nonce="script-nonce">y()</script>',
            InlineCodePolicy::addNonce('<script data-x="a src=b">y()</script>', $this->nonceFor())
        );
    }

    #[Test]
    public function tagAndAttributeNamesAreMatchedWithoutRegardToCase(): void
    {
        self::assertSame(
            '<SCRIPT nonce="script-nonce">a("</p>")</SCRIPT><script NONCE="x"></script><script SRC="/a.js"></script>',
            InlineCodePolicy::addNonce(
                '<SCRIPT>a("</p>")</SCRIPT><script NONCE="x"></script><script SRC="/a.js"></script>',
                $this->nonceFor()
            )
        );
    }

    #[Test]
    public function anUnterminatedScriptKeepsItsText(): void
    {
        self::assertSame('<script nonce="script-nonce">a(', InlineCodePolicy::addNonce('<script>a(', $this->nonceFor()));
    }

    #[Test]
    public function theTextOfScriptsAndStylesHoldsNoEventHandlers(): void
    {
        $html = '<script>var h = \'<a onclick="evil()">\';</script><style>a[onclick="x"]{}</style><a onclick="ok()">x</a>';

        self::assertSame(['ok()'], InlineCodePolicy::findEventHandlers($html));
    }

    #[Test]
    public function emptyHandlersAreSkippedAndAnyWhitespaceMayPrecedeAnAttribute(): void
    {
        $html = "<a onclick=\"\" onfocus=''>x</a><a\tonblur=\"b()\">y</a><a\nonload=\"c()\">z</a>";

        self::assertSame(['b()', 'c()'], InlineCodePolicy::findEventHandlers($html));
    }

    #[Test]
    public function rewriteConsumesTheNonceUnderTheDirectiveOfEachElement(): void
    {
        $nonce = new ConsumableNonce();

        InlineCodePolicy::rewrite('<script>a()</script><script>b()</script><style>c{}</style>', $nonce, static function (): void {
        });

        self::assertSame(2, $nonce->countInline(Directive::ScriptSrcElem));
        self::assertSame(1, $nonce->countInline(Directive::StyleSrcElem));
    }

    #[Test]
    public function withAnEnforcedPolicyTheNonceIsUsedAndTheHandlerHashReachesTheScriptAttributeDirective(): void
    {
        if (!InlineCodePolicy::isSupported()) {
            self::markTestSkipped('The collection for handler hashes needs TYPO3 14.3.');
        }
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
        $request = self::createStub(ServerRequestInterface::class);
        $request->method('getAttribute')->willReturnMap([['csp.policyBag', null, $policyBag]]);

        $html = (new InlineCodePolicy())->apply('<a onclick="y()">x</a><script>z()</script>', $request);

        self::assertSame(
            '<a onclick="y()">x</a><script nonce="' . $policyBag->nonce->value . '">z()</script>',
            $html
        );
        $collections = $policyBag->directiveHashCollection->asMutationCollections();
        self::assertCount(1, $collections);
        self::assertCount(1, $collections[0]->mutations);
        self::assertSame(Directive::ScriptSrcAttr, $collections[0]->mutations[0]->directive);
        self::assertEquals([HashValue::hash('y()')], $collections[0]->mutations[0]->sources);
    }

    #[Test]
    public function startTagsThatNeverEndAreScannedInLinearTime(): void
    {
        $html = str_repeat('<script x="1" ', 100000);

        $start = microtime(true);
        $withNonce = InlineCodePolicy::addNonce($html, $this->nonceFor());
        $handlers = InlineCodePolicy::findEventHandlers($html);
        $elapsed = microtime(true) - $start;

        self::assertSame($html, $withNonce);
        self::assertSame([], $handlers);
        self::assertLessThan(5.0, $elapsed);
    }

    #[Test]
    public function aStartTagThatNeverEndsLeavesTheRestOfTheDocumentUntouched(): void
    {
        $html = '<script>a()</script><p onclick="b()">x</p><style x="1" "<script>c()</script';

        self::assertSame(
            '<script nonce="script-nonce">a()</script><p onclick="b()">x</p><style x="1" "<script>c()</script',
            InlineCodePolicy::addNonce($html, $this->nonceFor())
        );
    }

    #[Test]
    public function handlersBehindAStartTagThatNeverEndsAreNotCollected(): void
    {
        // the quote after "title=" swallows the rest of the document, so the second paragraph is no tag of its own
        $html = '<p onclick="a()">x</p><i title="x <p onclick="b()">y</p>';

        self::assertSame(['a()'], InlineCodePolicy::findEventHandlers($html));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function markupWithoutInlineCodeProvider(): iterable
    {
        yield 'script start in a quoted attribute value' => ['<input value="a<script>b"><p>x</p>'];
        yield 'markup with a handler in a quoted attribute value' => ['<input name="q" value="<script></script><img src=x onerror=\'a()\'>">'];
        yield 'style start in a single quoted attribute value' => ['<div title=\'<style>a{}</style>\'>x</div>'];
        yield 'script in a comment' => ['<!-- <script>a()</script> --><p>x</p>'];
        yield 'script in a comment that holds a greater-than sign' => ['<!-- a > <script>a()</script> --><p>x</p>'];
        yield 'comment that never ends' => ['<p>x</p><!-- <script>a()</script>'];
        yield 'script in a textarea' => ['<textarea><script>a()</script><a onclick="b()">x</a></textarea>'];
        yield 'script in a title' => ['<title><script>a()</script></title>'];
    }

    #[Test]
    #[DataProvider('markupWithoutInlineCodeProvider')]
    public function markupThatOnlyLooksLikeInlineCodeStaysUntouched(string $html): void
    {
        self::assertSame($html, InlineCodePolicy::addNonce($html, $this->nonceFor()));
        self::assertSame([], InlineCodePolicy::findEventHandlers($html));
    }

    #[Test]
    public function aRealScriptBehindACommentOrAnAttributeValueStillGetsTheNonce(): void
    {
        self::assertSame(
            '<!-- <script>a()</script> --><input value="<script>"><script nonce="script-nonce">b()</script>',
            InlineCodePolicy::addNonce('<!-- <script>a()</script> --><input value="<script>"><script>b()</script>', $this->nonceFor())
        );
    }

    #[Test]
    public function theTextOfAStyleHoldsNoElementsAndNoHandlers(): void
    {
        $html = '<style>/* <script>a()</script><a onclick="x()"> */</style>';

        self::assertSame(
            '<style nonce="style-nonce">/* <script>a()</script><a onclick="x()"> */</style>',
            InlineCodePolicy::addNonce($html, $this->nonceFor())
        );
        self::assertSame([], InlineCodePolicy::findEventHandlers($html));
    }

    #[Test]
    public function aStyleKeepsNoSourceExemption(): void
    {
        self::assertSame(
            '<style src="x" nonce="style-nonce">a{}</style>',
            InlineCodePolicy::addNonce('<style src="x">a{}</style>', $this->nonceFor())
        );
    }

    #[Test]
    public function theTextOfAScriptThatNeverEndsHoldsNoEventHandlers(): void
    {
        self::assertSame([], InlineCodePolicy::findEventHandlers('<script>var h=\'<a onclick="x()">\';'));
    }

    #[Test]
    public function handlersAreFoundAsQuotedUnquotedAndSlashSeparatedAttributes(): void
    {
        self::assertSame(
            ['a()', 'b()', 'c()'],
            InlineCodePolicy::findEventHandlers('<a onclick="a()">x</a><b onfocus=b()>y</b><i/onblur=\'c()\'>z</i>')
        );
    }

    #[Test]
    public function aHandlerLookalikeInsideAQuotedValueIsNoHandler(): void
    {
        self::assertSame(['real()'], InlineCodePolicy::findEventHandlers('<a title=" onclick=\'fake()\' " onclick="real()">x</a>'));
    }

    #[Test]
    public function uppercaseHandlerAttributesAreFound(): void
    {
        self::assertSame(['a()'], InlineCodePolicy::findEventHandlers('<p ONCLICK="a()">x</p>'));
    }

    #[Test]
    public function withoutAnEnforcedPolicyTheHtmlStaysAsItIs(): void
    {
        $request = self::createStub(ServerRequestInterface::class);
        $request->method('getAttribute')->willReturn(null);
        $html = '<script>x()</script><a onclick="y()">z</a>';

        self::assertSame($html, (new InlineCodePolicy())->apply($html, $request));
    }
}
