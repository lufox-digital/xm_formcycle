<?php

declare(strict_types=1);

use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Mutation;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationMode;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Scope;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceKeyword;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceScheme;
use TYPO3\CMS\Core\Type\Map;

return Map::fromEntries([
    Scope::frontend(),

    new MutationCollection(
        // The inline code of an embedded form gets the nonce of the request or,
        // for event handlers, its hash added to the policy (InlineCodePolicy), so
        // neither script-src nor style-src-elem needs 'unsafe-inline'. Append
        // keeps the attribute directive from inheriting the sources of script-src.
        new Mutation(
            MutationMode::Append,
            Directive::ScriptSrcAttr,
            SourceKeyword::unsafeHashes
        ),
        new Mutation(
            MutationMode::Extend,
            Directive::FontSrc,
            SourceScheme::data
        )
    ),
]);
