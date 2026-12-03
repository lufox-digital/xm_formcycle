<?php

namespace Xima\XmFormcycle\Tests\Unit\ContentSecurityPolicy;

use Psr\Http\Message\ServerRequestInterface;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;
use Xima\XmFormcycle\ContentSecurityPolicy\InlineCodePolicy;

class InlineCodePolicyTest extends UnitTestCase
{
    private function nonceFor(): \Closure
    {
        return static fn (string $tagName): string => strtolower($tagName) . '-nonce';
    }

    /**
     * @test
     */
    public function inlineScriptsAndStylesGetTheNonceOfTheirKind(): void
    {
        $html = '<style>a{}</style><script type="text/javascript">x()</script>';

        self::assertSame(
            '<style nonce="style-nonce">a{}</style><script type="text/javascript" nonce="script-nonce">x()</script>',
            InlineCodePolicy::addNonce($html, $this->nonceFor())
        );
    }

    /**
     * @test
     */
    public function scriptsWithSourceAndElementsWithNonceStayUntouched(): void
    {
        $html = '<script src="/a.js"></script><script nonce="x">y()</script><style nonce="z"></style>';

        self::assertSame($html, InlineCodePolicy::addNonce($html, $this->nonceFor()));
    }

    /**
     * @test
     */
    public function aGreaterThanSignInsideAnAttributeDoesNotEndTheTag(): void
    {
        self::assertSame(
            '<script data-x="a>b" nonce="script-nonce">y()</script>',
            InlineCodePolicy::addNonce('<script data-x="a>b">y()</script>', $this->nonceFor())
        );
    }

    /**
     * @test
     */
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

    /**
     * @test
     */
    public function withoutAnEnforcedPolicyTheHtmlStaysAsItIs(): void
    {
        $request = $this->createMock(ServerRequestInterface::class);
        $request->method('getAttribute')->with('csp.policyBag')->willReturn(null);
        $html = '<script>x()</script><a onclick="y()">z</a>';

        self::assertSame($html, (new InlineCodePolicy())->apply($html, $request));
    }
}
