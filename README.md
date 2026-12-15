<div align="center">

![Extension icon](Resources/Public/Icons/Extension.svg)

# TYPO3 extension `xm_formcycle`

[![Latest version](https://typo3-badges.dev/badge/xm_formcycle/version/shields.svg)](https://extensions.typo3.org/extension/xm_formcycle)
[![Supported TYPO3 versions](https://typo3-badges.dev/badge/xm_formcycle/typo3/shields.svg)](https://extensions.typo3.org/extension/xm_formcycle)
[![Total downloads](https://typo3-badges.dev/badge/xm_formcycle/downloads/shields.svg)](https://packagist.org/packages/xima-media/xm_formcycle/stats)
[![TYPO3 extension](https://typo3-badges.dev/badge/xm_formcycle/extension/shields.svg)](https://extensions.typo3.org/extension/xm_formcycle)
[![Tests](https://github.com/xima-media/xm_formcycle/actions/workflows/tests.yml/badge.svg)](https://github.com/xima-media/xm_formcycle/actions/workflows/tests.yml)
[![codecov](https://codecov.io/gh/xima-media/xm_formcycle/graph/badge.svg?token=VUMQ5EUG02)](https://codecov.io/gh/xima-media/xm_formcycle)
[![Composer](https://typo3-badges.dev/badge/xm_formcycle/composer/shields.svg)](https://packagist.org/packages/xima/xima-typo3-formcycle)

</div>

A TYPO3 extension that connects to [formcycle](https://www.formcycle.eu/). Select your created forms and embed
them into your TYPO3 site.

## Requirements

* formcycle version 8 + installed plugin `Formularliste`
* PHP 8.2+
* TYPO3 14.3

## Installation

### Composer

```bash
composer require xima/xima-typo3-formcycle
```

### TER

[![TER version](https://typo3-badges.dev/badge/xm_formcycle/version/shields.svg)](https://extensions.typo3.org/extension/xm_formcycle)

Download the zip file from
[TYPO3 extension repository (TER)](https://extensions.typo3.org/extension/xm_formcycle).

## Configuration

The configuration of formcycle has been moved to
the [Site Sets](https://docs.typo3.org/m/typo3/reference-coreapi/main/en-us/ApiOverview/SiteHandling/SiteSets.html). Just add the Formcycle
Site Set to your Site Configuration:

![Site set](./Documentation/Images/site_set.png)

After that, you can enter your Formcycle credentials via the Site Settings module:

![Site settings](./Documentation/Images/site_settings.png)

### Content Security Policy

The integrated mode embeds the whole HTML document of a form, with inline scripts,
inline styles and inline event handlers. The extension adds the formcycle server to
the policy of the site and does not weaken it with `'unsafe-inline'`. Inline scripts
and styles of a form get the nonce of the request. The hash of every inline event
handler is added to `script-src-attr`, which TYPO3 takes into the policy only when
the site enables hashes in its `csp.yaml`:

```yaml
behavior:
  useHash: true
```

The nonce and the handler hashes apply to the integrated mode. The AJAX modes
load the form on the client and insert it with jQuery, so a site with a strict
policy has to allow the inline code of such a form itself. The iFrame mode needs
no inline code on the page, only the frame source that the extension adds.

A script of a form that adds a script or style element at runtime (for example
`$('<style>').text(...)`) has to give that element the nonce of the running
script. Read it while the script runs, `document.currentScript.nonce`, because
the property is empty in a callback that runs later, and assign it to the new
element's `nonce` property.

A form also evaluates expressions at runtime through `jQuery.globalEval`, for
example the label of its navigation bar. jQuery runs that code in a new script
element, which the policy blocks without a nonce. When the content element has
the option *Include jQuery* set, the extension loads a small script after its
jQuery that gives `globalEval` the nonce of the page. A script that an AJAX call
fetches does not get the nonce.

### Form import

By default the extension fetches the list of available forms from the formcycle
server on every request (cached). Alternatively you can import the forms into the
TYPO3 database once and serve them locally — this avoids remote calls during
frontend rendering and enables the form list/detail display mode and the link
wizard.

**1. Define a storage folder**

Create a sysfolder that will hold the imported form records and set its page id as
the `formcycle.storagePid` site setting (Site Settings module, *Formcycle*
category). As soon as a storage PID is configured, forms are read from the local
database instead of the remote server.

Optionally set `formcycle.detailPid` to the page that contains the form detail
plugin, so list entries can link to their detail view.

**2. Run the import**

Import the forms for all configured sites via the CLI command:

```bash
typo3 formcycle:import-forms
```

The command creates new form records, updates changed ones and removes forms that
no longer exist on the formcycle server. Schedule it (e.g. via cron or the
scheduler) to keep the local data in sync.

### Route Enhancer

The route enhancer provides SEO-friendly URLs for the form detail view
(`/{form_id}`). It is loaded automatically via the site set.

### Link wizard page restriction
To restrict the page tree in the link wizard to only show pages with formcycle form records, you can set it in you page TSconfig of your sitepackage:
```
// all configuration options are optional
TCEMAIN.linkHandler.formcycleForm {
    configuration {
        storagePid = 42
        pageTreeMountPoints = 42
        hidePageTree = 1
    }
}
```

## Developer

If you want to modify the [fluid template](Resources/Private/Templates/Formcycle.html), add template paths via
TypoScript constants:

```typo3_typoscript
plugin.tx_xmformcycle {
    view {
        templateRootPath = EXT:your_ext/Resources/Private/Templates
        partialRootPath = EXT:your_ext/Resources/Private/Partials
        layoutRootPath = EXT:your_ext/Resources/Private/Layouts
    }
}
```

Copy and modify the `Formcycle.html` to the Templates directory.

## Migration from version 9 to 10

If you are upgrading from version 9 to 10 (TYPO3 v12 to v13), you need to perform the following steps:

### 1. Migrate Extension configuration

The extension configuration of the formcycle URL and formcycle client ID have been moved to the TYPO3 system settings. You need to manually
migrate the settings from `$GLOBALS['TYPO3_CONF_VARS']['EXTENSIONS']['xm_formcycle']` to the `config/settings/<identifier>/settings.yaml`.

### 2. Run Upgrade wizard

In version 10 of this extension, the flexform settings have been moved to regular TCA fields. To migrate your existing content elements, run
the Upgrade Wizard in the TYPO3 backend or via CLI:

```bash
typo3 upgrade:run xmFormcycle_flexformMigrationddev
```

## License

This project is licensed under [GNU General Public License 2.0 (or later)](LICENSE.md).
