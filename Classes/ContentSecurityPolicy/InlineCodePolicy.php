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
final readonly class InlineCodePolicy
{
    // A start tag is found in two steps, the name first and then the attributes anchored right behind it.
    // One pattern for both would be tried again at every later start tag after a failure, which is
    // quadratic for a document with many start tags that never end. Possessive quantifiers keep the
    // matcher iterative, because a backtracking match exhausts the JIT stack of PCRE on a large document.
    private const MARKUP_START_PATTERN = '/<(?:(?<comment>!--)|(?<name>[a-z][^\s>\/]*+))/i';

    private const ATTRIBUTES_PATTERN = '/\G(?<attributes>(?:"[^"]*+"|\'[^\']*+\'|[^\'">]++)*+)>/';

    private const ATTRIBUTE_PATTERN = '/\G[\s\/]*+(?<name>[^\s"\'>\/=]++)(?:\s*+=\s*+(?:"(?<double>[^"]*+)"|\'(?<single>[^\']*+)\'|(?<bare>[^\s"\'=<>`]++)))?/';

    // The browser reads the text of these elements as text and never as markup.
    private const TEXT_ELEMENTS = ['script', 'style', 'textarea', 'title'];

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
     * @param callable(string): void $registerHandlerHash Registers the hash of one event handler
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
     * script, which then needs a nonce of its own. Only real start tags count, the
     * text of an element, a comment and a quoted attribute value hold none.
     *
     * @param callable(string): string $nonceForTag Returns the nonce for the tag name
     */
    public static function addNonce(string $html, callable $nonceForTag): string
    {
        return self::walkTags(
            $html,
            static function (array $tag) use ($nonceForTag): string {
                $name = strtolower($tag['name']);
                if (
                    ($name !== 'script')
                    && ($name !== 'style')
                ) {
                    return $tag['text'];
                }

                $names = array_column(self::attributes($tag['attributes']), 'name');
                if (
                    in_array('nonce', $names, true)
                    || (
                        ($name === 'script')
                        && in_array('src', $names, true)
                    )
                ) {
                    return $tag['text'];
                }

                return sprintf(
                    '<%s%s nonce="%s">',
                    $tag['name'],
                    $tag['attributes'],
                    htmlspecialchars($nonceForTag($tag['name']), ENT_QUOTES)
                );
            }
        );
    }

    /**
     * Returns the decoded values of all inline event handler attributes (onclick
     * and the like), the form the browser hashes. Only attributes of real start
     * tags count. The text of an element, a comment and a quoted attribute value
     * hold none.
     *
     * @return list<string>
     */
    public static function findEventHandlers(string $html): array
    {
        $handlers = [];
        self::walkTags(
            $html,
            static function (array $tag) use (&$handlers): string {
                foreach (self::attributes($tag['attributes']) as $attribute) {
                    if (
                        ($attribute['value'] !== '')
                        && (preg_match('/^on[a-z]+$/i', $attribute['name']) === 1)
                    ) {
                        $handlers[] = html_entity_decode($attribute['value'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
                    }
                }

                return $tag['text'];
            }
        );

        return array_values(array_unique($handlers));
    }

    /**
     * Walks the start tags of the document in order. The callback returns the replacement of a start tag.
     * Comments and the text of script, style, textarea and title elements are skipped, as a browser reads
     * them as text. A start tag or comment that never ends swallows the rest of the document in a browser,
     * so the rest stays as it is. A pattern that fails with an error returns the HTML unchanged, so the
     * policy blocks the inline code instead of the form disappearing.
     *
     * @param callable(array{name: string, attributes: string, text: string}): string $onStartTag
     */
    private static function walkTags(string $html, callable $onStartTag): string
    {
        $result = '';
        $emitted = 0;
        $position = 0;
        while (true) {
            $found = preg_match(self::MARKUP_START_PATTERN, $html, $markup, PREG_OFFSET_CAPTURE, $position);
            if ($found === false) {
                return $html;
            }
            if ($found === 0) {
                break;
            }

            $start = $markup[0][1];
            if ($markup['comment'][1] >= 0) {
                $position = self::endOfComment($html, $start);
                if ($position === null) {
                    break;
                }
                continue;
            }

            $attributes = preg_match(
                self::ATTRIBUTES_PATTERN,
                $html,
                $match,
                PREG_OFFSET_CAPTURE,
                $start + strlen($markup[0][0]),
            );
            if ($attributes === false) {
                return $html;
            }
            if ($attributes === 0) {
                break;
            }

            $end = $match[0][1] + strlen($match[0][0]);
            $name = $markup['name'][0] ?? '';
            $result .= substr($html, $emitted, $start - $emitted) . $onStartTag([
                'name' => $name,
                'attributes' => $match['attributes'][0],
                'text' => substr($html, $start, $end - $start),
            ]);
            $emitted = $end;
            $position = self::endOfTextElement($html, $name, $end);
        }

        return $result . substr($html, $emitted);
    }

    /**
     * Returns the offset behind the comment that starts at the given offset, or null when the comment never ends.
     */
    private static function endOfComment(string $html, int $start): ?int
    {
        $commentEnd = strpos($html, '-->', $start + 4);

        return $commentEnd === false ? null : $commentEnd + 3;
    }

    /**
     * Returns the offset where scanning goes on after a start tag. The text of script, style, textarea and
     * title elements is skipped up to its end tag, while any other element is scanned right behind its start tag.
     */
    private static function endOfTextElement(string $html, string $name, int $tagEnd): int
    {
        if (!in_array(strtolower($name), self::TEXT_ELEMENTS, true)) {
            return $tagEnd;
        }

        $textEnd = stripos($html, '</' . $name, $tagEnd);

        return $textEnd === false ? strlen($html) : $textEnd;
    }

    /**
     * Splits the attribute text of a start tag into names and decoded values. A quoted value is read as a
     * whole, so what looks like an attribute inside it is none. A slash separates attributes as well.
     *
     * @return list<array{name: string, value: string}>
     */
    private static function attributes(string $attributes): array
    {
        $result = [];
        $offset = 0;
        while (preg_match(self::ATTRIBUTE_PATTERN, $attributes, $match, PREG_UNMATCHED_AS_NULL, $offset) === 1) {
            $result[] = [
                'name' => strtolower($match['name']),
                'value' => (string)($match['double'] ?? $match['single'] ?? $match['bare'] ?? ''),
            ];
            $offset += strlen($match[0]);
        }

        return $result;
    }
}
