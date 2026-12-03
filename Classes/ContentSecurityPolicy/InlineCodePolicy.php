<?php

namespace Xima\XmFormcycle\ContentSecurityPolicy;

use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\ConsumableNonce;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Middleware\PolicyBag;

/**
 * Makes the inline code of a fetched form HTML pass the Content Security Policy
 * of the page without 'unsafe-inline'. Inline scripts and styles get the nonce
 * of the request, inline event handlers get their hash added to the policy.
 */
final class InlineCodePolicy
{
    // Possessive quantifiers keep the matcher iterative. A form document is large
    // and a backtracking match exhausts the JIT stack of PCRE.
    private const OPEN_TAG_PATTERN = '/<(?<name>script|style)(?=[\s>\/])(?<attributes>(?:"[^"]*+"|\'[^\']*+\'|[^\'">]++)*+)>/i';

    private const ATTRIBUTE_TAG_PATTERN = '/<[a-z][^\s>\/]*+(?:"[^"]*+"|\'[^\']*+\'|[^\'">]++)*+>/i';

    private const QUOTED_VALUE_PATTERN = '/"[^"]*+"|\'[^\']*+\'/';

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
     * The text of an element is never searched for tags, so a tag inside a script
     * string stays as it is.
     *
     * @param callable(string): string $nonceForTag returns the nonce for the tag name
     */
    public static function addNonce(string $html, callable $nonceForTag): string
    {
        return self::walkElements(
            $html,
            static function (array $tag) use ($nonceForTag): string {
                $attributes = $tag['attributes'];
                $isScript = strtolower($tag['name']) === 'script';
                // The browser also reads a slash as the separator of attributes, and a
                // quoted value is no attribute name, so the check sees the names only.
                $names = (string)preg_replace(self::QUOTED_VALUE_PATTERN, '""', $attributes);
                if (self::hasAttribute($names, 'nonce') || ($isScript && self::hasAttribute($names, 'src'))) {
                    return $tag['text'];
                }

                return sprintf(
                    '<%s%s nonce="%s">',
                    $tag['name'],
                    $attributes,
                    htmlspecialchars($nonceForTag($tag['name']), ENT_QUOTES)
                );
            },
            true
        );
    }

    /**
     * Returns the decoded values of all inline event handler attributes (onclick
     * and the like), the form the browser hashes. The text of scripts and styles
     * holds no attributes and is skipped.
     *
     * @return list<string>
     */
    public static function findEventHandlers(string $html): array
    {
        $markup = self::walkElements($html, static fn (array $tag): string => $tag['text'], false);

        $handlers = [];
        if (preg_match_all(self::ATTRIBUTE_TAG_PATTERN, $markup, $tags) === false) {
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

    private static function hasAttribute(string $attributeNames, string $name): bool
    {
        return preg_match('/(?:^|[\s\/])' . $name . '\s*=/i', $attributeNames) === 1;
    }

    /**
     * Walks the document from one script or style start tag to the next. The
     * callback returns the replacement of a start tag. The text of the element
     * up to its end tag is kept or dropped. A match that fails returns the HTML
     * unchanged, so the policy blocks the inline code instead of the form
     * disappearing.
     *
     * @param callable(array{name: string, attributes: string, text: string}): string $onStartTag
     */
    private static function walkElements(string $html, callable $onStartTag, bool $keepElementText): string
    {
        $result = '';
        $offset = 0;
        while (preg_match(self::OPEN_TAG_PATTERN, $html, $match, PREG_OFFSET_CAPTURE, $offset) === 1) {
            $start = $match[0][1];
            $afterTag = $start + strlen($match[0][0]);
            $result .= substr($html, $offset, $start - $offset);
            $result .= $onStartTag([
                'name' => $match['name'][0],
                'attributes' => $match['attributes'][0],
                'text' => $match[0][0],
            ]);

            $end = stripos($html, '</' . $match['name'][0], $afterTag);
            $end = $end === false ? strlen($html) : $end;
            if ($keepElementText) {
                $result .= substr($html, $afterTag, $end - $afterTag);
            }
            $offset = $end;
        }
        if (preg_last_error() !== PREG_NO_ERROR) {
            return $html;
        }

        return $result . substr($html, $offset);
    }
}
