<?php

namespace Xima\XmFormcycle\DataProcessing;

use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Frontend\ContentObject\ContentObjectRenderer;
use Xima\XmFormcycle\ContentSecurityPolicy\InlineCodePolicy;
use Xima\XmFormcycle\Dto\IntegrationMode;
use Xima\XmFormcycle\Service\FormcycleServiceFactory;

class IntegratedProcessor extends AbstractProcessor
{
    public function __construct(
        FormcycleServiceFactory $formcycleServiceFactory,
        private readonly InlineCodePolicy $inlineCodePolicy,
    ) {
        parent::__construct($formcycleServiceFactory);
    }

    public function subProcess(
        ContentObjectRenderer $cObj,
        array $contentObjectConfiguration,
        array $processorConfiguration,
        array $processedData
    ): array {
        $form = $this->inlineCodePolicy->apply(
            $this->formcycleService->getFormHtml($this->settings),
            $cObj->getRequest()
        );

        /** @var PageRenderer $pageRenderer */
        $pageRenderer = GeneralUtility::makeInstance(PageRenderer::class);
        if ($this->settings->loadFormcycleJquery) {
            $pageRenderer->addJsFile('EXT:xm_formcycle/Resources/Public/JavaScript/Frontend/jquery.min.js');
            $pageRenderer->addJsFile('EXT:xm_formcycle/Resources/Public/JavaScript/Frontend/jquery-nonce.js');
        }
        if ($this->settings->loadFormcycleJqueryUi) {
            $pageRenderer->addJsFile('EXT:xm_formcycle/Resources/Public/JavaScript/Frontend/jquery-ui.min.js');
            $pageRenderer->addCssFile('EXT:xm_formcycle/Resources/Public/Css/Frontend/jquery-ui.min.css');
        }

        $processedData['form'] = [];
        $processedData['form']['html'] = $form;

        return $processedData;
    }

    protected function getIntegrationMode(): IntegrationMode
    {
        return IntegrationMode::Integrated;
    }
}
