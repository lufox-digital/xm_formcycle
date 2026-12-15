<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\Tests\Functional\Frontend;

use TYPO3\CMS\Core\Cache\Backend\Typo3DatabaseBackend;
use TYPO3\CMS\Core\Cache\CacheManager;
use TYPO3\CMS\Core\Core\Environment;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Scope;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\Framework\Frontend\InternalRequest;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;
use Xima\XmFormcycle\ContentSecurityPolicy\InlineCodePolicy;
use Xima\XmFormcycle\Tests\Functional\FormcycleMockTrait;

final class StrictContentSecurityPolicyTest extends FunctionalTestCase
{
    use FormcycleMockTrait;

    protected array $coreExtensionsToLoad = [
        'fluid_styled_content',
    ];

    protected array $testExtensionsToLoad = [
        'typo3conf/ext/xm_formcycle/Tests/Functional/Fixtures/Extensions/csp_fixture',
        'typo3conf/ext/xm_formcycle',
    ];

    protected array $configurationToUseInTestInstance = [
        'HTTP' => ['handler' => ['formcycleMock' => [self::class, 'formcycleMockMiddleware']]],
        'SYS' => [
            'features' => ['security.frontend.enforceContentSecurityPolicy' => true],
            'caching' => ['cacheConfigurations' => ['pages' => ['backend' => Typo3DatabaseBackend::class]]],
        ],
    ];

    protected function setUp(): void
    {
        if (!InlineCodePolicy::isSupported()) {
            self::markTestSkipped('The strict mode needs TYPO3 14.3.');
        }
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../Fixtures/content.csv');
        // The scope of a site is a singleton and keeps the settings of the first request of the process.
        Scope::reset();
        $this->writeSiteConfiguration([], ['  strictContentSecurityPolicy: true']);
        // event handlers can only be allowed by hash when the site uses hashes
        GeneralUtility::writeFile(Environment::getConfigPath() . '/sites/main/csp.yaml', "behavior:\n  useNonce: true\n  useHash: true\n");
        $this->get(CacheManager::class)->getCache('pages')->flush();
        $this->setUpFrontendRootPage(1, [
            'constants' => [
                'EXT:fluid_styled_content/Configuration/TypoScript/constants.typoscript',
                'EXT:xm_formcycle/Configuration/Sets/Formcycle/constants.typoscript',
            ],
            'setup' => [
                'EXT:fluid_styled_content/Configuration/TypoScript/setup.typoscript',
                'EXT:xm_formcycle/Configuration/Sets/Formcycle/setup.typoscript',
                'EXT:xm_formcycle/Tests/Functional/Frontend/Fixtures/page.typoscript',
            ],
        ]);
    }

    protected function tearDown(): void
    {
        // The test skipped in setUp before the instance existed, so there is nothing to tear down.
        if (!InlineCodePolicy::isSupported()) {
            return;
        }

        // The scope keeps the site with the strict setting, which the next test class of the process must not see.
        Scope::reset();
        parent::tearDown();
    }

    public function testScriptAndStyleKeepTheNonceInsteadOfUnsafeInline(): void
    {
        $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/single'));
        $directives = $this->parsePolicy($response->getHeaderLine('Content-Security-Policy'));

        foreach (['script-src', 'style-src-elem'] as $directive) {
            self::assertNotContains("'unsafe-inline'", $directives[$directive] ?? [], $directive);
        }
        self::assertContains('https://formcycle.example.org/formcycle/', $directives['style-src-elem'] ?? []);
        self::assertContains('https://formcycle.example.org/formcycle/', $directives['connect-src'] ?? []);
        self::assertContains('https://formcycle.example.org/formcycle/', $directives['img-src'] ?? []);
        self::assertContains('https://scripts.example.org', $directives['script-src'] ?? [], 'sources of other extensions stay');
    }

    public function testInlineElementsOfTheFormCarryTheNonceOfThePolicy(): void
    {
        $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/single'));
        $body = (string)$response->getBody();

        $directives = $this->parsePolicy($response->getHeaderLine('Content-Security-Policy'));
        $scriptNonce = $this->nonceOf('/<script nonce="([^"]+)">document\.querySelectorAll\(/', $body);
        $styleNonce = $this->nonceOf('/<style nonce="([^"]+)">\.xfc-mock-form/', $body);
        self::assertContains("'nonce-" . $scriptNonce . "'", $directives['script-src'] ?? []);
        self::assertContains("'nonce-" . $styleNonce . "'", $directives['style-src-elem'] ?? []);
    }

    public function testEventHandlerOfTheFormIsAllowedByHash(): void
    {
        $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/single'));
        $directives = $this->parsePolicy($response->getHeaderLine('Content-Security-Policy'));

        $hash = "'sha256-" . base64_encode(hash('sha256', 'this.dataset.focused = 1', true)) . "'";
        self::assertContains("'unsafe-hashes'", $directives['script-src-attr'] ?? []);
        self::assertContains($hash, $directives['script-src-attr'] ?? []);
        // the attribute directive must not inherit the sources of script-src
        foreach ($directives['script-src-attr'] ?? [] as $source) {
            self::assertContains($source, ["'unsafe-hashes'", $hash, "'report-sample'"], 'unexpected source in script-src-attr');
        }
    }

    public function testRepeatedRequestsKeepNonceHashAndPolicy(): void
    {
        $hash = "'sha256-" . base64_encode(hash('sha256', 'this.dataset.focused = 1', true)) . "'";

        // The formcycle element is rendered uncached, so each request renders it again with a nonce of its own.
        foreach (['first', 'second'] as $request) {
            $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/single'));
            $directives = $this->parsePolicy($response->getHeaderLine('Content-Security-Policy'));

            self::assertContains($hash, $directives['script-src-attr'] ?? [], $request . ' request');
            self::assertNotContains("'unsafe-inline'", $directives['script-src'] ?? [], $request . ' request');
            $nonce = $this->nonceOf('/<style nonce="([^"]+)">/', (string)$response->getBody());
            self::assertContains("'nonce-" . $nonce . "'", $directives['style-src-elem'] ?? [], $request . ' request');
        }
    }

    public function testJqueryOfTheExtensionIsFollowedByTheNonceScript(): void
    {
        $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/single'));
        $body = (string)$response->getBody();

        $jquery = strpos($body, 'jquery.min.js');
        $nonceScript = strpos($body, 'jquery-nonce.js');
        $jqueryUi = strpos($body, 'jquery-ui.min.js');
        self::assertNotFalse($jquery);
        self::assertNotFalse($nonceScript);
        self::assertGreaterThan($jquery, $nonceScript, 'the wrapper needs jQuery');
        self::assertGreaterThan($nonceScript, $jqueryUi, 'jQuery UI loads after the wrapper');
    }

    public function testElementWithoutFormcycleJqueryGetsNoNonceScript(): void
    {
        $body = (string)$this->executeFrontendSubRequest(new InternalRequest('http://localhost/no-jquery'))->getBody();

        self::assertStringContainsString('xfc-mock-form', $body);
        self::assertStringNotContainsString('jquery.min.js', $body);
        self::assertStringNotContainsString('jquery-nonce.js', $body);
    }

    public function testAjaxFormKeepsTheStrictPolicyAndIsNotCovered(): void
    {
        $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/ajax'));
        $directives = $this->parsePolicy($response->getHeaderLine('Content-Security-Policy'));

        self::assertNotContains("'unsafe-inline'", $directives['script-src'] ?? []);
        self::assertContains('https://formcycle.example.org/formcycle/', $directives['img-src'] ?? []);
    }

    public function testPageWithoutFormKeepsSitePolicy(): void
    {
        $response = $this->executeFrontendSubRequest(new InternalRequest('http://localhost/'));
        $directives = $this->parsePolicy($response->getHeaderLine('Content-Security-Policy'));

        self::assertContains('https://scripts.example.org', $directives['script-src'] ?? [], 'the policy of the site is there');
        self::assertNotContains("'unsafe-hashes'", $directives['script-src-attr'] ?? []);
        self::assertStringNotContainsString('formcycle.example.org', $response->getHeaderLine('Content-Security-Policy'));
    }

    private function nonceOf(string $pattern, string $body): string
    {
        self::assertSame(1, preg_match($pattern, $body, $matches), 'inline element has a nonce');

        return $matches[1] ?? '';
    }

    /**
     * @return array<string, string[]>
     */
    private function parsePolicy(string $header): array
    {
        $directives = [];
        foreach (array_filter(array_map(trim(...), explode(';', $header))) as $directive) {
            $parts = explode(' ', $directive);
            $directives[array_shift($parts)] = $parts;
        }
        return $directives;
    }
}
