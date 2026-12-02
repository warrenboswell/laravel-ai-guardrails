<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Facades;

use Closure;
use Illuminate\Contracts\Support\Arrayable;
use Illuminate\Support\Facades\Facade;
use JsonSerializable;
use stdClass;
use UnitEnum;
use WarrenBoswell\LaravelAiGuardrails\AiGuardrails as AiGuardrailsManager;
use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\ArithmeticAuditResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CanonicalGroundResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CatalogGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\CitationGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\PiiRedactionResult;
use WarrenBoswell\LaravelAiGuardrails\Results\QuoteGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Results\RetryOutcome;
use WarrenBoswell\LaravelAiGuardrails\Results\StateTransitionResult;
use WarrenBoswell\LaravelAiGuardrails\Results\UrlGuardResult;

/**
 * @method static string wrapUntrustedInput(string $input, ?string $tag = null)
 * @method static array{wrapped: string, tag: string, opening_tag: string, closing_tag: string} wrapUntrustedInputWithNonce(string $input, ?string $baseTag = null, int $nonceBytes = 4)
 * @method static string stripBoundaryTags(string $input, ?string $tag = null)
 * @method static PiiRedactionResult redactPii(string $input, ?list<string> $types = null)
 * @method static ArithmeticAuditResult verifyArithmetic(array<string, mixed> $extracted, ?float $tolerance = null)
 * @method static CanonicalGroundResult groundRecords(iterable<int|string, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable> $canonicalRecords, array<int, mixed> $aiMatches, string $canonicalKey = 'id', string $matchKey = 'id', list<string> $allowedAiFields = ['match_reason'], array<string, mixed> $aiFieldDefaults = [], bool $renameCanonicalIdToMatchKey = false)
 * @method static QuoteGuardResult calculateQuote(array<string, mixed> $extracted, array<string, mixed> $rateCard = [], array<string, float> $urgencyMultipliers = [], array<string, string> $urgencySlas = [], int $minUnitBound = 1, int $maxUnitBound = 500, ?string $currencySymbol = null, ?string $rateCardName = null)
 * @method static CatalogGuardResult enforceCatalog(iterable<int|string, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable> $catalogItems, array<string, mixed> $aiResult, int $maxExcludedSample = 4, string $idKey = 'id', string $matchIdKey = 'item_id', string $priceKey = 'price', string $stockKey = 'in_stock', string $tagsKey = 'tags', string $categoryKey = 'category', string $nameKey = 'name', string $budgetFilterKey = 'max_budget', ?string $currencySymbol = null, array<string, mixed> $hardFilters = [])
 * @method static UrlGuardResult auditUrls(string $text, ?list<string> $allowedDomains = null, ?bool $blockMarkdownImages = null, ?bool $blockPrivateTargets = null, bool $allowSubdomains = true, ?string $groundedContext = null, list<string> $allowedUrls = [], bool $requireHttps = false)
 * @method static bool isSafeUrl(string $url, ?list<string> $allowedDomains = null, bool $allowSubdomains = true, bool $requireHttps = false)
 * @method static CitationGuardResult verifyCitations(iterable<int|string, string|array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable> $sources, array<int, mixed> $citations, string $sourceIdKey = 'id', string $sourceContentKey = 'content', string $citationSourceKey = 'source_id', string $citationQuoteKey = 'quote', int $minQuoteLength = 8, bool $caseSensitive = false)
 * @method static StateTransitionResult verifyTransition(string|UnitEnum $currentState, string|UnitEnum $proposedState, array<string, list<string|UnitEnum>> $allowedTransitions, array<string, mixed> $parameters = [], array<string, array<string, mixed>> $parameterBounds = [], bool $allowNoOp = false)
 * @method static RetryOutcome<mixed, RetryableGuardResult> retry(Closure(?string, int): mixed $attempt, Closure(mixed): RetryableGuardResult $verify, int $maxAttempts = 2, ?string $additionalRetryInstructions = null)
 *
 * @see AiGuardrailsManager
 */
class AiGuardrails extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return AiGuardrailsManager::class;
    }
}
