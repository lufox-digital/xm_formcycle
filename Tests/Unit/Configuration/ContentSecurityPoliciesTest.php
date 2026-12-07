<?php

namespace Xima\XmFormcycle\Tests\Unit\Configuration;

use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Mutation;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationMode;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceKeyword;
use TYPO3\CMS\Core\Type\Map;
use TYPO3\TestingFramework\Core\Unit\UnitTestCase;

class ContentSecurityPoliciesTest extends UnitTestCase
{
    /**
     * @return list<Mutation>
     */
    private function loadMutations(): array
    {
        /** @var Map $policies */
        $policies = require __DIR__ . '/../../../Configuration/ContentSecurityPolicies.php';

        $mutations = [];
        foreach ($policies->values() as $value) {
            if ($value instanceof MutationCollection) {
                array_push($mutations, ...$value->mutations);
            }
        }

        return $mutations;
    }

    #[Test]
    public function noMutationReplacesADirective(): void
    {
        foreach ($this->loadMutations() as $mutation) {
            self::assertNotSame(MutationMode::Set, $mutation->mode, $mutation->directive->value);
        }
    }

    #[Test]
    public function scriptAndStyleElementDirectivesAreNotWeakenedWithUnsafeInline(): void
    {
        $weakened = [];
        foreach ($this->loadMutations() as $mutation) {
            if (in_array($mutation->directive, [Directive::ScriptSrc, Directive::StyleSrcElem], true)
                && in_array(SourceKeyword::unsafeInline, $mutation->sources, true)
            ) {
                $weakened[] = $mutation->directive->value;
            }
        }

        self::assertSame([], $weakened);
    }

    #[Test]
    public function eventHandlerHashesAreAppendedToTheAttributeDirectiveOnly(): void
    {
        $modes = [];
        foreach ($this->loadMutations() as $mutation) {
            if ($mutation->directive === Directive::ScriptSrcAttr) {
                $modes[] = [$mutation->mode, $mutation->sources];
            }
        }

        self::assertSame([[MutationMode::Append, [SourceKeyword::unsafeHashes]]], $modes);
    }
}
