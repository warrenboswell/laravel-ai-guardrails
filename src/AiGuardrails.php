<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Support\Arrayable;
use InvalidArgumentException;
use JsonSerializable;
use SensitiveParameter;
use stdClass;
use UnitEnum;
use WarrenBoswell\LaravelAiGuardrails\Contracts\GuardResult;
use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Events\GuardrailFailed;
use WarrenBoswell\LaravelAiGuardrails\Events\GuardrailPassed;
use WarrenBoswell\LaravelAiGuardrails\Events\PiiRedacted;
use WarrenBoswell\LaravelAiGuardrails\Guards\ArithmeticGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\CanonicalRecordGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\CitationGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\ConstrainedCatalogGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\PiiRedactionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\PromptBoundaryGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\RateCardQuoteGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\StateTransitionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\UrlGuard;
use WarrenBoswell\LaravelAiGuardrails\Results\ArithmeticAuditResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CanonicalGroundResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CatalogGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CitationGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\PiiRedactionResult;
use WarrenBoswell\LaravelAiGuardrails\Results\QuoteGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\RetryOutcome;
use WarrenBoswell\LaravelAiGuardrails\Results\StateTransitionResult;
use WarrenBoswell\LaravelAiGuardrails\Results\UrlGuardResult;

readonly class AiGuardrails
{
    /**
     * @param  array<string, array<string, array<string, mixed>>>  $rateCards
     */
    public function __construct(
        public PromptBoundaryGuard $promptBoundary = new PromptBoundaryGuard,
        public PiiRedactionGuard $piiRedaction = new PiiRedactionGuard,
        public ArithmeticGuard $arithmetic = new ArithmeticGuard,
        public CanonicalRecordGuard $canonicalRecord = new CanonicalRecordGuard,
        public RateCardQuoteGuard $rateCardQuote = new RateCardQuoteGuard,
        public ConstrainedCatalogGuard $constrainedCatalog = new ConstrainedCatalogGuard,
        public string $defaultBoundaryTag = 'sandbox_input',
        public float $defaultArithmeticTolerance = 0.02,
        public string $defaultCurrencySymbol = '$',
        public array $rateCards = [],
        public UrlGuard $url = new UrlGuard,
        public CitationGuard $citation = new CitationGuard,
        public StateTransitionGuard $stateTransition = new StateTransitionGuard,
        public bool $dispatchEvents = false,
    ) {}

    /**
     * Wrap untrusted user or document text inside a sanitized XML/HTML boundary tag.
     */
    public function wrapUntrustedInput(string $input, ?string $tag = null): string
    {
        return $this->promptBoundary->wrap($input, $tag ?? $this->defaultBoundaryTag);
    }

    /**
     * Wrap untrusted text inside a cryptographically suffixed spotlighting tag (<tag_nonce>).
     *
     * @return array{wrapped: string, tag: string, opening_tag: string, closing_tag: string}
     */
    public function wrapUntrustedInputWithNonce(string $input, ?string $baseTag = null, int $nonceBytes = 4): array
    {
        return $this->promptBoundary->wrapWithNonce($input, $baseTag ?? $this->defaultBoundaryTag, $nonceBytes);
    }

    /**
     * Strip spoofed opening/closing boundary tags from untrusted text.
     */
    public function stripBoundaryTags(string $input, ?string $tag = null): string
    {
        return $this->promptBoundary->strip($input, $tag ?? $this->defaultBoundaryTag);
    }

    /**
     * Redact PII and secret tokens into reversible numbered placeholders before calling an external LLM.
     *
     * @param  list<string>|null  $types
     */
    public function redactPii(#[SensitiveParameter] string $input, ?array $types = null): PiiRedactionResult
    {
        $result = $this->piiRedaction->redact($input, $types);

        if ($this->dispatchEvents && $result->hasRedactions()) {
            $this->dispatchEvent(new PiiRedacted(
                redactedCount: $result->redactedCount,
                detectedTypes: $result->detectedTypes,
                placeholders: array_keys($result->tokenMap),
                headline: $result->headline,
            ));
        }

        return $result;
    }

    /**
     * Verify extracted financial totals and line items deterministically in PHP.
     *
     * @param  array<string, mixed>  $extracted
     */
    public function verifyArithmetic(array $extracted, ?float $tolerance = null): ArithmeticAuditResult
    {
        $result = $this->arithmetic->verify($extracted, $tolerance ?? $this->defaultArithmeticTolerance);
        $this->emitResultEvent('arithmetic', $result);

        return $result;
    }

    /**
     * Ground AI-selected record IDs against canonical PHP, Query Builder, or Eloquent records.
     *
     * @param  iterable<array-key, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $canonicalRecords
     * @param  array<int, mixed>  $aiMatches
     * @param  list<string>  $allowedAiFields
     * @param  array<string, mixed>  $aiFieldDefaults
     */
    public function groundRecords(
        iterable $canonicalRecords,
        array $aiMatches,
        string $canonicalKey = 'id',
        string $matchKey = 'id',
        array $allowedAiFields = ['match_reason'],
        array $aiFieldDefaults = [],
        bool $renameCanonicalIdToMatchKey = false,
    ): CanonicalGroundResult {
        $result = $this->canonicalRecord->ground(
            canonicalRecords: $canonicalRecords,
            aiMatches: $aiMatches,
            canonicalKey: $canonicalKey,
            matchKey: $matchKey,
            allowedAiFields: $allowedAiFields,
            aiFieldDefaults: $aiFieldDefaults,
            renameCanonicalIdToMatchKey: $renameCanonicalIdToMatchKey,
        );

        $this->emitResultEvent('canonical_record', $result);

        return $result;
    }

    /**
     * Calculate a deterministic ballpark quote from a fixed PHP rate card.
     *
     * @param  array<string, mixed>  $extracted
     * @param  array<string, array{label?: string, base: int|float, per_unit: int|float, unit_label?: string, default_units?: int}>  $rateCard
     * @param  array<string, float>  $urgencyMultipliers
     * @param  array<string, string>  $urgencySlas
     */
    public function calculateQuote(
        array $extracted,
        array $rateCard = [],
        array $urgencyMultipliers = [],
        array $urgencySlas = [],
        int $minUnitBound = 1,
        int $maxUnitBound = 500,
        ?string $currencySymbol = null,
        ?string $rateCardName = null,
    ): QuoteGuardResult {
        $resolvedRateCard = $rateCard;

        if ($resolvedRateCard === [] && $rateCardName !== null) {
            if (! isset($this->rateCards[$rateCardName])) {
                throw new InvalidArgumentException("Configured rate card [$rateCardName] was not found.");
            }

            /** @var array<string, array{label?: string, base: int|float, per_unit: int|float, unit_label?: string, default_units?: int}> $namedCard */
            $namedCard = $this->rateCards[$rateCardName];
            $resolvedRateCard = $namedCard;
        }

        $result = $this->rateCardQuote->calculate(
            extracted: $extracted,
            rateCard: $resolvedRateCard,
            urgencyMultipliers: $urgencyMultipliers,
            urgencySlas: $urgencySlas,
            minUnitBound: $minUnitBound,
            maxUnitBound: $maxUnitBound,
            currencySymbol: $currencySymbol ?? $this->defaultCurrencySymbol,
        );

        $this->emitResultEvent('rate_card_quote', $result);

        return $result;
    }

    /**
     * Enforce canonical catalog IDs, budget ceilings, stock availability, categories, and required tags.
     *
     * @param  iterable<array-key, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $catalogItems
     * @param  array<string, mixed>  $aiResult
     * @param  array{
     *     max_budget?: int|float|string|null,
     *     min_budget?: int|float|string|null,
     *     require_in_stock?: bool,
     *     required_tags?: list<string>,
     *     allowed_categories?: list<string>
     * }  $hardFilters
     */
    public function enforceCatalog(
        iterable $catalogItems,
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
        $result = $this->constrainedCatalog->enforce(
            catalogItems: $catalogItems,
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
            currencySymbol: $currencySymbol ?? $this->defaultCurrencySymbol,
            hardFilters: $hardFilters,
        );

        $this->emitResultEvent('constrained_catalog', $result);

        return $result;
    }

    /**
     * Audit and sanitize Markdown image beacons, unsafe URI schemes, SSRF hosts, and ungrounded/unapproved URLs.
     *
     * @param  list<string>|null  $allowedDomains
     * @param  list<string>  $allowedUrls
     */
    public function auditUrls(
        string $text,
        ?array $allowedDomains = null,
        ?bool $blockMarkdownImages = null,
        ?bool $blockPrivateTargets = null,
        bool $allowSubdomains = true,
        ?string $groundedContext = null,
        array $allowedUrls = [],
        bool $requireHttps = false,
    ): UrlGuardResult {
        $result = $this->url->audit(
            text: $text,
            allowedDomains: $allowedDomains,
            blockMarkdownImages: $blockMarkdownImages,
            blockPrivateTargets: $blockPrivateTargets,
            allowSubdomains: $allowSubdomains,
            groundedContext: $groundedContext,
            allowedUrls: $allowedUrls,
            requireHttps: $requireHttps,
        );

        $this->emitResultEvent('url', $result);

        return $result;
    }

    /**
     * Determine whether an AI-extracted tool-call URL is safe to request over HTTP/HTTPS.
     *
     * @param  list<string>|null  $allowedDomains
     */
    public function isSafeUrl(
        string $url,
        ?array $allowedDomains = null,
        bool $allowSubdomains = true,
        bool $requireHttps = false,
    ): bool {
        return $this->url->isSafeUrl($url, $allowedDomains, $allowSubdomains, $requireHttps);
    }

    /**
     * Verify RAG or document-extraction citations against canonical source documents.
     *
     * @param  iterable<array-key, string|array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $sources
     * @param  array<int, mixed>  $citations
     */
    public function verifyCitations(
        iterable $sources,
        array $citations,
        string $sourceIdKey = 'id',
        string $sourceContentKey = 'content',
        string $citationSourceKey = 'source_id',
        string $citationQuoteKey = 'quote',
        int $minQuoteLength = 8,
        bool $caseSensitive = false,
    ): CitationGuardResult {
        $result = $this->citation->verify(
            sources: $sources,
            citations: $citations,
            sourceIdKey: $sourceIdKey,
            sourceContentKey: $sourceContentKey,
            citationSourceKey: $citationSourceKey,
            citationQuoteKey: $citationQuoteKey,
            minQuoteLength: $minQuoteLength,
            caseSensitive: $caseSensitive,
        );

        $this->emitResultEvent('citation', $result);

        return $result;
    }

    /**
     * Validate an AI-proposed state machine transition and optional numeric/enum parameter bounds.
     *
     * @param  array<string, list<string|UnitEnum>>  $allowedTransitions
     * @param  array<string, mixed>  $parameters
     * @param  array<string, array{
     *     min?: int|float,
     *     max?: int|float,
     *     allowed?: list<string|int|float|bool|UnitEnum>,
     *     required?: bool
     * }>  $parameterBounds
     */
    public function verifyTransition(
        string|UnitEnum $currentState,
        string|UnitEnum $proposedState,
        array $allowedTransitions,
        array $parameters = [],
        array $parameterBounds = [],
        bool $allowNoOp = false,
    ): StateTransitionResult {
        $result = $this->stateTransition->verify(
            currentState: $currentState,
            proposedState: $proposedState,
            allowedTransitions: $allowedTransitions,
            parameters: $parameters,
            parameterBounds: $parameterBounds,
            allowNoOp: $allowNoOp,
        );

        $this->emitResultEvent('state_transition', $result);

        return $result;
    }

    /**
     * Execute an AI callback with deterministic guardrail verification and automatic self-correction retries.
     *
     * @template TPayload
     * @template TResult of RetryableGuardResult
     *
     * @param  Closure(?string, int): TPayload  $attempt  Receives (?string $retryPrompt, int $attemptNumber)
     * @param  Closure(TPayload): TResult  $verify
     * @return RetryOutcome<TPayload, TResult>
     */
    public function retry(
        Closure $attempt,
        Closure $verify,
        int $maxAttempts = 2,
        ?string $additionalRetryInstructions = null,
    ): RetryOutcome {
        $limit = max(1, $maxAttempts);
        $retryPrompt = null;
        $retryPrompts = [];
        $attemptNumber = 0;

        do {
            $attemptNumber++;
            $payload = $attempt($retryPrompt, $attemptNumber);
            $result = $verify($payload);

            if ($result->passed() || $attemptNumber >= $limit) {
                return new RetryOutcome(
                    payload: $payload,
                    result: $result,
                    attempts: $attemptNumber,
                    retryPrompts: $retryPrompts,
                );
            }

            $retryPrompt = $result->toRetryPrompt($additionalRetryInstructions);

            if ($retryPrompt === null) {
                return new RetryOutcome(
                    payload: $payload,
                    result: $result,
                    attempts: $attemptNumber,
                    retryPrompts: $retryPrompts,
                );
            }

            $retryPrompts[] = $retryPrompt;
        } while ($attemptNumber < $limit);

        return new RetryOutcome(
            payload: $payload,
            result: $result,
            attempts: $attemptNumber,
            retryPrompts: $retryPrompts,
        );
    }

    private function emitResultEvent(string $guardName, GuardResult $result): void
    {
        if (! $this->dispatchEvents) {
            return;
        }

        if ($result->passed()) {
            $this->dispatchEvent(new GuardrailPassed($guardName, $result));

            return;
        }

        $retryPrompt = $result instanceof RetryableGuardResult ? $result->toRetryPrompt() : null;
        $this->dispatchEvent(new GuardrailFailed($guardName, $result, $retryPrompt));
    }

    private function dispatchEvent(object $event): void
    {
        $container = Container::getInstance();
        $dispatcher = null;

        if ($container->bound('events')) {
            $dispatcher = $container->make('events');
        } elseif ($container->bound(Dispatcher::class)) {
            $dispatcher = $container->make(Dispatcher::class);
        }

        if ($dispatcher instanceof Dispatcher) {
            $dispatcher->dispatch($event);
        }
    }
}
