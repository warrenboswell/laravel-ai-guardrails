<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails;

use Illuminate\Container\Container;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Support\Arrayable;
use Illuminate\Support\Collection;
use Illuminate\Support\ServiceProvider;
use JsonSerializable;
use stdClass;
use WarrenBoswell\LaravelAiGuardrails\Contracts\PiiEntityDetector;
use WarrenBoswell\LaravelAiGuardrails\Guards\ArithmeticGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\CanonicalRecordGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\CitationGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\ConstrainedCatalogGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\PiiRedactionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\PromptBoundaryGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\RateCardQuoteGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\StateTransitionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\UrlGuard;
use WarrenBoswell\LaravelAiGuardrails\Results\CanonicalGroundResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CatalogGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CitationGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Support\RemotePiiDetector;

class AiGuardrailsServiceProvider extends ServiceProvider
{
    /**
     * Register the AI Guardrails singleton, guard bindings, and merge package configuration.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/ai-guardrails.php', 'ai-guardrails');

        $this->app->singleton(AiGuardrails::class, static function (Application $app): AiGuardrails {
            /** @var ConfigRepository $configRepo */
            $configRepo = $app->make('config');
            /** @var array<string, mixed> $config */
            $config = $configRepo->get('ai-guardrails', []);
            $currencySymbol = is_string($config['currency_symbol'] ?? null) && $config['currency_symbol'] !== ''
                ? $config['currency_symbol']
                : '$';
            $boundaryTag = is_string($config['boundary_tag'] ?? null) && $config['boundary_tag'] !== ''
                ? $config['boundary_tag']
                : 'sandbox_input';
            $tolerance = is_numeric($config['arithmetic_tolerance'] ?? null)
                ? (float) $config['arithmetic_tolerance']
                : 0.02;

            /** @var list<string> $piiTypes */
            $piiTypes = is_array($config['pii_types'] ?? null)
                ? array_values(array_filter($config['pii_types'], 'is_string'))
                : PiiRedactionGuard::DEFAULT_TYPES;

            $rawCustomPatterns = is_array($config['custom_pii_patterns'] ?? null) ? $config['custom_pii_patterns'] : [];
            /** @var array<string, string> $customPiiPatterns */
            $customPiiPatterns = [];

            foreach ($rawCustomPatterns as $type => $pattern) {
                if (is_string($type) && $type !== '' && is_string($pattern) && $pattern !== '') {
                    $customPiiPatterns[$type] = $pattern;
                }
            }

            /** @var array<string, mixed> $piiService */
            $piiService = is_array($config['pii_service'] ?? null) ? $config['pii_service'] : [];
            $piiServiceUrl = is_string($piiService['url'] ?? null) ? trim($piiService['url']) : '';
            $piiServiceKey = is_string($piiService['api_key'] ?? null) && $piiService['api_key'] !== ''
                ? $piiService['api_key']
                : null;
            $piiServicePath = is_string($piiService['detect_path'] ?? null) && trim($piiService['detect_path']) !== ''
                ? trim($piiService['detect_path'])
                : '/v1/detect';
            $piiServiceThreshold = is_numeric($piiService['threshold'] ?? null)
                ? (float) $piiService['threshold']
                : 0.38;
            $piiServiceTimeout = is_numeric($piiService['timeout'] ?? null)
                ? (float) $piiService['timeout']
                : 3.0;
            $piiServiceFailMode = is_string($piiService['fail_mode'] ?? null)
                && in_array($piiService['fail_mode'], [RemotePiiDetector::FAIL_OPEN, RemotePiiDetector::FAIL_CLOSED], true)
                ? $piiService['fail_mode']
                : RemotePiiDetector::FAIL_CLOSED;
            /** @var list<string> $piiServiceLabels */
            $piiServiceLabels = is_array($piiService['labels'] ?? null)
                ? array_values(array_filter($piiService['labels'], static fn (mixed $label): bool => is_string($label) && trim($label) !== ''))
                : [];

            $entityDetector = null;

            if ($app->bound(PiiEntityDetector::class)) {
                /** @var PiiEntityDetector $boundDetector */
                $boundDetector = $app->make(PiiEntityDetector::class);
                $entityDetector = $boundDetector;
            } elseif ($piiServiceUrl !== '') {
                $entityDetector = new RemotePiiDetector(
                    baseUrl: $piiServiceUrl,
                    apiKey: $piiServiceKey,
                    threshold: $piiServiceThreshold,
                    timeoutSeconds: $piiServiceTimeout,
                    failMode: $piiServiceFailMode,
                    detectPath: $piiServicePath,
                );
            }

            /** @var list<string> $allowedUrlDomains */
            $allowedUrlDomains = is_array($config['allowed_url_domains'] ?? null)
                ? array_values(array_filter($config['allowed_url_domains'], 'is_string'))
                : [];
            $blockMarkdownImages = (bool) ($config['block_markdown_images'] ?? true);
            $dispatchEvents = (bool) ($config['dispatch_events'] ?? false);

            /** @var array<string, array<string, array<string, mixed>>> $rateCards */
            $rateCards = is_array($config['rate_cards'] ?? null) ? $config['rate_cards'] : [];
            $defaultRateCard = is_array($rateCards['default'] ?? null) ? $rateCards['default'] : [];

            return new AiGuardrails(
                promptBoundary: new PromptBoundaryGuard(defaultTag: $boundaryTag),
                piiRedaction: new PiiRedactionGuard(
                    defaultTypes: $piiTypes !== [] ? $piiTypes : PiiRedactionGuard::DEFAULT_TYPES,
                    customPatterns: $customPiiPatterns,
                    entityDetector: $entityDetector,
                    defaultEntityLabels: $piiServiceLabels,
                ),
                arithmetic: new ArithmeticGuard(defaultTolerance: $tolerance),
                canonicalRecord: new CanonicalRecordGuard,
                rateCardQuote: new RateCardQuoteGuard(
                    defaultCurrencySymbol: $currencySymbol,
                    defaultRateCard: $defaultRateCard,
                ),
                constrainedCatalog: new ConstrainedCatalogGuard(
                    defaultCurrencySymbol: $currencySymbol,
                ),
                defaultBoundaryTag: $boundaryTag,
                defaultArithmeticTolerance: $tolerance,
                defaultCurrencySymbol: $currencySymbol,
                rateCards: $rateCards,
                url: new UrlGuard(
                    defaultAllowedDomains: $allowedUrlDomains,
                    defaultBlockMarkdownImages: $blockMarkdownImages,
                ),
                citation: new CitationGuard,
                stateTransition: new StateTransitionGuard,
                dispatchEvents: $dispatchEvents,
            );
        });

        $this->app->bind(
            PromptBoundaryGuard::class,
            static fn (Application $app): PromptBoundaryGuard => $app->make(AiGuardrails::class)->promptBoundary,
        );

        $this->app->bind(
            PiiRedactionGuard::class,
            static fn (Application $app): PiiRedactionGuard => $app->make(AiGuardrails::class)->piiRedaction,
        );

        $this->app->bind(
            ArithmeticGuard::class,
            static fn (Application $app): ArithmeticGuard => $app->make(AiGuardrails::class)->arithmetic,
        );

        $this->app->bind(
            CanonicalRecordGuard::class,
            static fn (Application $app): CanonicalRecordGuard => $app->make(AiGuardrails::class)->canonicalRecord,
        );

        $this->app->bind(
            RateCardQuoteGuard::class,
            static fn (Application $app): RateCardQuoteGuard => $app->make(AiGuardrails::class)->rateCardQuote,
        );

        $this->app->bind(
            ConstrainedCatalogGuard::class,
            static fn (Application $app): ConstrainedCatalogGuard => $app->make(AiGuardrails::class)->constrainedCatalog,
        );

        $this->app->bind(
            UrlGuard::class,
            static fn (Application $app): UrlGuard => $app->make(AiGuardrails::class)->url,
        );

        $this->app->bind(
            CitationGuard::class,
            static fn (Application $app): CitationGuard => $app->make(AiGuardrails::class)->citation,
        );

        $this->app->bind(
            StateTransitionGuard::class,
            static fn (Application $app): StateTransitionGuard => $app->make(AiGuardrails::class)->stateTransition,
        );
    }

    /**
     * Bootstrap publishable configuration and Laravel Collection macros.
     */
    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/ai-guardrails.php' => $this->app->configPath('ai-guardrails.php'),
            ], 'ai-guardrails-config');
        }

        $this->registerCollectionMacros();
    }

    private function registerCollectionMacros(): void
    {
        if (! Collection::hasMacro('groundAiMatches')) {
            Collection::macro('groundAiMatches', function (
                array $aiMatches,
                string $canonicalKey = 'id',
                string $matchKey = 'id',
                array $allowedAiFields = ['match_reason'],
                array $aiFieldDefaults = [],
                bool $renameCanonicalIdToMatchKey = false,
            ): CanonicalGroundResult {
                /** @var list<string> $normalizedAllowedFields */
                $normalizedAllowedFields = array_values(array_filter($allowedAiFields, 'is_string'));

                /** @var Collection<array-key, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable> $this */
                return Container::getInstance()->make(AiGuardrails::class)->groundRecords(
                    canonicalRecords: $this,
                    aiMatches: $aiMatches,
                    canonicalKey: $canonicalKey,
                    matchKey: $matchKey,
                    allowedAiFields: $normalizedAllowedFields,
                    aiFieldDefaults: $aiFieldDefaults,
                    renameCanonicalIdToMatchKey: $renameCanonicalIdToMatchKey,
                );
            });
        }

        if (! Collection::hasMacro('enforceAiCatalog')) {
            Collection::macro('enforceAiCatalog', function (
                array $aiResult,
                int $maxExcludedSample = 4,
                string $idKey = 'id',
                string $matchIdKey = 'item_id',
                string $priceKey = 'price',
                string $stockKey = 'in_stock',
                string $tagsKey = 'tags',
                string $categoryKey = 'category',
                string $nameKey = 'name',
                string $budgetFilterKey = 'max_budget',
                ?string $currencySymbol = null,
                array $hardFilters = [],
            ): CatalogGuardResult {
                /** @var Collection<array-key, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable> $this */
                return Container::getInstance()->make(AiGuardrails::class)->enforceCatalog(
                    catalogItems: $this,
                    aiResult: $aiResult,
                    maxExcludedSample: $maxExcludedSample,
                    idKey: $idKey,
                    matchIdKey: $matchIdKey,
                    priceKey: $priceKey,
                    stockKey: $stockKey,
                    tagsKey: $tagsKey,
                    categoryKey: $categoryKey,
                    nameKey: $nameKey,
                    budgetFilterKey: $budgetFilterKey,
                    currencySymbol: $currencySymbol,
                    hardFilters: $hardFilters,
                );
            });
        }

        if (! Collection::hasMacro('verifyAiCitations')) {
            Collection::macro('verifyAiCitations', function (
                array $citations,
                string $sourceIdKey = 'id',
                string $sourceContentKey = 'content',
                string $citationSourceKey = 'source_id',
                string $citationQuoteKey = 'quote',
                int $minQuoteLength = 8,
                bool $caseSensitive = false,
            ): CitationGuardResult {
                /** @var Collection<array-key, string|array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable> $this */
                return Container::getInstance()->make(AiGuardrails::class)->verifyCitations(
                    sources: $this,
                    citations: $citations,
                    sourceIdKey: $sourceIdKey,
                    sourceContentKey: $sourceContentKey,
                    citationSourceKey: $citationSourceKey,
                    citationQuoteKey: $citationQuoteKey,
                    minQuoteLength: $minQuoteLength,
                    caseSensitive: $caseSensitive,
                );
            });
        }
    }
}
