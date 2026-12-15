<?php

declare(strict_types=1);

namespace Xima\XmFormcycle\ContentSecurityPolicy;

use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\ConsumableNonce;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\DirectiveHashCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Middleware\PolicyBag;

/**
 * Makes the inline code of a fetched form HTML pass the Content Security Policy
 * of the page without 'unsafe-inline'. Inline scripts and styles get the nonce
 * of the request, inline event handlers get their hash added to the policy.
 */
final class InlineCodePolicy
{
    // A start tag is found in two steps, the name first and then the attributes anchored right behind it.
    // One pattern for both would be tried again at every later start tag after a failure, which is
    // quadratic for a document with many start tags that never end. Possessive quantifiers keep the
    // matcher iterative, because a backtracking match exhausts the JIT stack of PCRE on a large document.
    private const ELEMENT_START_PATTERN = '/<(?<name>script|style)(?=[\s>\/])/i';

    private const TAG_START_PATTERN = '/<(?<name>[a-z][^\s>\/]*+)/i';

    private const ATTRIBUTES_PATTERN = '/\G(?<attributes>(?:"[^"]*+"|\'[^\']*+\'|[^\'">]++)*+)>/';

    private const QUOTED_VALUE_PATTERN = '/"[^"]*+"|\'[^\']*+\'/';

    private const HANDLER_PATTERN = '/\son[a-z]+\s*=\s*(?:"(?<double>[^"]*)"|\'(?<single>[^\']*)\')/i';

    /**
     * Whether the installed TYPO3 can register the hash of an inline event handler. The strict mode needs it,
     * TYPO3 13.4 has no collection for such hashes.
     */
    public static function isSupported(): bool
    {
        return class_exists(DirectiveHashCollection::class);
    }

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
     * none. Scripts with a source are left alone, so they follow the source rules
     * of the policy. A policy with 'strict-dynamic' ignores those rules for such a
     * script, which then needs a nonce of its own. The text of an element is never
     * searched for tags, so a tag inside a script string stays as it is.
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
        $offset = 0;
        while (($tag = self::nextTag($markup, self::TAG_START_PATTERN, $offset)) !== null) {
            if ($tag === false) {
                return [];
            }
            preg_match_all(self::HANDLER_PATTERN, $tag['attributes'], $matches, PREG_SET_ORDER);
            foreach ($matches as $match) {
                $value = ($match['single'] ?? '') !== '' ? $match['single'] : ($match['double'] ?? '');
                if ($value !== '') {
                    $handlers[] = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                }
            }
            $offset = $tag['end'];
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
     * up to its end tag is kept or dropped. A start tag that never ends swallows
     * the rest of the document in a browser, so the rest stays as it is. A match
     * that fails returns the HTML unchanged, so the policy blocks the inline code
     * instead of the form disappearing.
     *
     * @param callable(array{name: string, attributes: string, text: string}): string $onStartTag
     */
    private static function walkElements(string $html, callable $onStartTag, bool $keepElementText): string
    {
        $result = '';
        $offset = 0;
        while (($tag = self::nextTag($html, self::ELEMENT_START_PATTERN, $offset)) !== null) {
            if ($tag === false) {
                return $html;
            }
            $result .= substr($html, $offset, $tag['start'] - $offset);
            $result .= $onStartTag([
                'name' => $tag['name'],
                'attributes' => $tag['attributes'],
                'text' => substr($html, $tag['start'], $tag['end'] - $tag['start']),
            ]);

            $end = stripos($html, '</' . $tag['name'], $tag['end']);
            $end = $end === false ? strlen($html) : $end;
            if ($keepElementText) {
                $result .= substr($html, $tag['end'], $end - $tag['end']);
            }
            $offset = $end;
        }

        return $result . substr($html, $offset);
    }

    /**
     * Finds the next complete start tag at or after the offset. Returns null when no tag or no
     * further complete tag follows, and false when a pattern fails with an error.
     *
     * @return array{name: string, attributes: string, start: int, end: int}|false|null
     */
    private static function nextTag(string $html, string $startPattern, int $offset): array|false|null
    {
        $start = preg_match($startPattern, $html, $name, PREG_OFFSET_CAPTURE, $offset);
        if ($start === false) {
            return false;
        }
        if ($start === 0) {
            return null;
        }

        $nameEnd = $name[0][1] + strlen($name[0][0]);
        $attributes = preg_match(self::ATTRIBUTES_PATTERN, $html, $match, PREG_OFFSET_CAPTURE, $nameEnd);
        if ($attributes === false) {
            return false;
        }
        if ($attributes === 0) {
            return null;
        }

        return [
            'name' => $name['name'][0],
            'attributes' => $match['attributes'][0],
            'start' => $name[0][1],
            'end' => $match[0][1] + strlen($match[0][0]),
        ];
    }
}
