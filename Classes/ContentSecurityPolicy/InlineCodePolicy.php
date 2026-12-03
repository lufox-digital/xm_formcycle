<?php

namespace Xima\XmFormcycle\ContentSecurityPolicy;

use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\ConsumableNonce;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Middleware\PolicyBag;

/**
 * Makes the inline code of a fetched form HTML pass the Content Security Policy
 * of the page without 'unsafe-inline': inline scripts and styles get the nonce
 * of the request, inline event handlers get their hash added to the policy.
 */
final class InlineCodePolicy
{
    // Possessive quantifiers keep the matcher iterative: a form document is large
    // and a backtracking match exhausts the JIT stack of PCRE.
    private const TAG_PATTERN = '/<(?<name>script|style)(?<attributes>(?:"[^"]*+"|\'[^\']*+\'|[^\'">]++)*+)>/i';

    private const ATTRIBUTE_TAG_PATTERN = '/<[a-z][^\s>\/]*+(?:"[^"]*+"|\'[^\']*+\'|[^\'">]++)*+>/i';

    private const HANDLER_PATTERN = '/\son[a-z]+\s*=\s*(?:"(?<double>[^"]*)"|\'(?<single>[^\']*)\')/i';

    /**
     * Applies the policy of the request to the form HTML. Without an enforced
     * policy the HTML stays as it is.
     */
    public function apply(string $html, ServerRequestInterface $request): string
    {
        $policyBag = $request->getAttribute('csp.policyBag');
        if (!$policyBag instanceof PolicyBag) {
            return $html;
        }

        return self::rewrite(
            $html,
            $policyBag->nonce,
            static fn (string $handler) => $policyBag->directiveHashCollection->addInlineHash(
                Directive::ScriptSrcAttr,
                $handler
            )
        );
    }

    /**
     * Gives the inline elements the nonce and reports every inline event handler
     * to the callback, which registers its hash.
     *
     * @param callable(string): void $registerHandlerHash
     */
    public static function rewrite(string $html, ConsumableNonce $nonce, callable $registerHandlerHash): string
    {
        foreach (self::findEventHandlers($html) as $handler) {
            $registerHandlerHash($handler);
        }

        return self::addNonce(
            $html,
            static fn (string $tagName): string => $nonce->consumeInline(
                strtolower($tagName) === 'script' ? Directive::ScriptSrcElem : Directive::StyleSrcElem
            )
        );
    }

    /**
     * Adds a nonce attribute to every inline script and style element that has
     * none. Scripts with a source are left alone, the policy allows them by host.
     *
     * @param callable(string): string $nonceForTag returns the nonce for the tag name
     */
    public static function addNonce(string $html, callable $nonceForTag): string
    {
        $result = preg_replace_callback(
            self::TAG_PATTERN,
            static function (array $match) use ($nonceForTag): string {
                $attributes = $match['attributes'];
                if (preg_match('/\snonce\s*=/i', $attributes) === 1) {
                    return $match[0];
                }
                if (strtolower($match['name']) === 'script' && preg_match('/\ssrc\s*=/i', $attributes) === 1) {
                    return $match[0];
                }

                return sprintf(
                    '<%s%s nonce="%s">',
                    $match['name'],
                    $attributes,
                    htmlspecialchars($nonceForTag($match['name']), ENT_QUOTES)
                );
            },
            $html
        );

        // The HTML is kept as it is when the match fails, the policy then blocks
        // the inline code instead of the form disappearing.
        return $result ?? $html;
    }

    /**
     * Returns the decoded values of all inline event handler attributes (onclick
     * and the like), the form the browser hashes.
     *
     * @return list<string>
     */
    public static function findEventHandlers(string $html): array
    {
        $handlers = [];
        if (preg_match_all(self::ATTRIBUTE_TAG_PATTERN, $html, $tags) === false) {
            return [];
        }
        foreach ($tags[0] as $tag) {
            preg_match_all(self::HANDLER_PATTERN, $tag, $matches, PREG_SET_ORDER);
            foreach ($matches as $match) {
                $value = ($match['single'] ?? '') !== '' ? $match['single'] : ($match['double'] ?? '');
                if ($value !== '') {
                    $handlers[] = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                }
            }
        }

        return array_values(array_unique($handlers));
    }
}
