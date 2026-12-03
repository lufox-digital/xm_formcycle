<?php

namespace Xima\XmFormcycle\Tests\Unit\Configuration;

use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Mutation;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationMode;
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

    /**
     * @test
     */
    public function scriptAndStyleDirectivesAreExtendedNotReplaced(): void
    {
        $modes = [];
        foreach ($this->loadMutations() as $mutation) {
            if (in_array($mutation->directive, [Directive::ScriptSrc, Directive::StyleSrcElem], true)) {
                $modes[$mutation->directive->value] = $mutation->mode;
            }
        }

        self::assertSame(
            [
                Directive::ScriptSrc->value => MutationMode::Extend,
                Directive::StyleSrcElem->value => MutationMode::Extend,
            ],
            $modes,
        );
    }
}
