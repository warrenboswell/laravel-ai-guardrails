<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use Illuminate\Contracts\Support\Arrayable;
use JsonSerializable;
use stdClass;
use WarrenBoswell\LaravelAiGuardrails\Results\CatalogGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Support\NumberParser;
use WarrenBoswell\LaravelAiGuardrails\Support\RecordNormalizer;

readonly class ConstrainedCatalogGuard
{
    public function __construct(
        private string $defaultCurrencySymbol = '$',
    ) {}

    /**
     * Re-hydrate matched catalog IDs from canonical PHP/Eloquent/Query-Builder data and strip budget, stock, category, tag, or missing-ID violations.
     *
     * @param  iterable<array-key, array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $catalogItems
     * @param  array<string, mixed>  $aiResult
     * @param  array{
     *     max_budget?: int|float|string|null,
     *     min_budget?: int|float|string|null,
     *     require_in_stock?: bool,
     *     required_tags?: list<string>,
     *     allowed_categories?: list<string>
     * }  $hardFilters  Application-enforced constraints that tighten or override LLM-inferred applied_filters
     */
    public function enforce(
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
        $symbol = $currencySymbol ?? $this->defaultCurrencySymbol;
        $catalogList = [];
        $catalogById = [];

        foreach ($catalogItems as $rawItem) {
            $item = RecordNormalizer::toArray($rawItem);

            if ($item === null) {
                continue;
            }

            $rawId = $item[$idKey] ?? null;
            $id = is_scalar($rawId) ? (string) $rawId : '';

            if ($id !== '') {
                $catalogList[] = $item;
                $catalogById[$id] = $item;
            }
        }

        $rawFilters = is_array($aiResult['applied_filters'] ?? null) ? $aiResult['applied_filters'] : [];
        $aiMaxBudget = NumberParser::toFloat($rawFilters[$budgetFilterKey] ?? null);
        $hardMaxBudget = NumberParser::toFloat($hardFilters['max_budget'] ?? $hardFilters[$budgetFilterKey] ?? null);

        $maxBudget = match (true) {
            $hardMaxBudget !== null && $aiMaxBudget !== null => min($hardMaxBudget, $aiMaxBudget),
            $hardMaxBudget !== null => $hardMaxBudget,
            default => $aiMaxBudget,
        };

        $aiMinBudget = NumberParser::toFloat($rawFilters['min_budget'] ?? null);
        $hardMinBudget = NumberParser::toFloat($hardFilters['min_budget'] ?? null);
        $minBudget = match (true) {
            $hardMinBudget !== null && $aiMinBudget !== null => max($hardMinBudget, $aiMinBudget),
            $hardMinBudget !== null => $hardMinBudget,
            default => $aiMinBudget,
        };

        $requireInStock = (bool) ($hardFilters['require_in_stock'] ?? false)
            || (bool) ($rawFilters['require_in_stock'] ?? false);

        $aiTags = is_array($rawFilters['required_tags'] ?? null) ? $rawFilters['required_tags'] : [];
        $hardTags = is_array($hardFilters['required_tags'] ?? null) ? $hardFilters['required_tags'] : [];
        /** @var list<string> $requiredTags */
        $requiredTags = array_values(array_unique([
            ...$this->normalizeTags($hardTags),
            ...$this->normalizeTags($aiTags),
        ]));

        $rawAllowedCategories = is_array($hardFilters['allowed_categories'] ?? null)
            ? $hardFilters['allowed_categories']
            : [];
        $allowedCategories = $this->normalizeTags($rawAllowedCategories);

        $rawMatches = is_array($aiResult['matched_items'] ?? null) ? $aiResult['matched_items'] : [];
        $verified = [];
        $verifiedIds = [];
        $seenIds = [];
        $blockedCount = 0;
        /** @var list<array{id: string, reason: string}> $blockedSubmissions */
        $blockedSubmissions = [];

        foreach ($rawMatches as $rawMatch) {
            $match = RecordNormalizer::toArray($rawMatch);

            if ($match === null) {
                continue;
            }

            $rawItemId = $match[$matchIdKey] ?? $match[$idKey] ?? null;
            $itemId = is_scalar($rawItemId) ? (string) $rawItemId : '';

            if ($itemId === '') {
                $blockedCount++;
                $blockedSubmissions[] = [
                    'id' => '(missing)',
                    'reason' => 'Missing catalog item ID',
                ];

                continue;
            }

            if (isset($seenIds[$itemId])) {
                continue;
            }

            $seenIds[$itemId] = true;

            if (! isset($catalogById[$itemId])) {
                $blockedCount++;
                $blockedSubmissions[] = [
                    'id' => $itemId,
                    'reason' => 'Non-existent / hallucinated catalog ID',
                ];

                continue;
            }

            $canonical = $catalogById[$itemId];
            $violationReason = $this->evaluateCandidateViolation(
                candidate: $canonical,
                priceKey: $priceKey,
                stockKey: $stockKey,
                tagsKey: $tagsKey,
                categoryKey: $categoryKey,
                maxBudget: $maxBudget,
                minBudget: $minBudget,
                requireInStock: $requireInStock,
                requiredTags: $requiredTags,
                allowedCategories: $allowedCategories,
                symbol: $symbol,
            );

            if ($violationReason !== null) {
                $blockedCount++;
                $blockedSubmissions[] = [
                    'id' => $itemId,
                    'reason' => $violationReason,
                ];

                continue;
            }

            $verifiedIds[(string) $canonical[$idKey]] = true;
            $rawReason = $match['match_reason'] ?? null;
            $verified[] = [
                ...$canonical,
                'match_reason' => array_key_exists('match_reason', $canonical)
                    ? $canonical['match_reason']
                    : (is_scalar($rawReason) && (string) $rawReason !== '' ? (string) $rawReason : 'Matched canonical catalog attributes.'),
            ];
        }

        $activeCategories = array_values(array_unique(array_filter(
            array_map(
                static fn (array $item): string => is_string($item[$categoryKey] ?? null) ? $item[$categoryKey] : '',
                $verified,
            ),
            static fn (string $category): bool => $category !== '',
        )));

        $excludedItems = [];

        if ($maxExcludedSample > 0) {
            foreach ($catalogList as $candidate) {
                $rawCandidateId = $candidate[$idKey] ?? null;
                $candidateId = is_scalar($rawCandidateId) ? (string) $rawCandidateId : '';

                if (isset($verifiedIds[$candidateId])) {
                    continue;
                }

                $candidateCategory = is_string($candidate[$categoryKey] ?? null) ? $candidate[$categoryKey] : '';

                if ($activeCategories !== [] && $candidateCategory !== '' && ! in_array($candidateCategory, $activeCategories, true)) {
                    continue;
                }

                $reason = $this->evaluateCandidateViolation(
                    candidate: $candidate,
                    priceKey: $priceKey,
                    stockKey: $stockKey,
                    tagsKey: $tagsKey,
                    categoryKey: $categoryKey,
                    maxBudget: $maxBudget,
                    minBudget: $minBudget,
                    requireInStock: $requireInStock,
                    requiredTags: $requiredTags,
                    allowedCategories: $allowedCategories,
                    symbol: $symbol,
                );

                if ($reason !== null) {
                    $rawName = $candidate[$nameKey] ?? null;
                    $excludedItems[] = [
                        'name' => is_scalar($rawName) && (string) $rawName !== '' ? (string) $rawName : $candidateId,
                        'price' => NumberParser::toFloat($candidate[$priceKey] ?? null),
                        'reason' => $reason,
                    ];
                }

                if (count($excludedItems) >= $maxExcludedSample) {
                    break;
                }
            }
        }

        $verifiedCount = count($verified);
        $guardHeadline = $blockedCount > 0
            ? "PHP Filter Guard Blocked $blockedCount Out-of-Bounds Match(es)"
            : 'PHP Catalog Guard Passed';
        $guardDetail = $blockedCount > 0
            ? sprintf(
                '%d canonical item(s) verified; %d candidate(s) stripped for missing ID, stock, tag, category, or budget bounds.',
                $verifiedCount,
                $blockedCount,
            )
            : sprintf(
                '%d canonical item(s) verified and %d constraint-failing item(s) excluded by PHP.',
                $verifiedCount,
                count($excludedItems),
            );

        $appliedFilters = [
            'max_budget' => $maxBudget,
            'require_in_stock' => $requireInStock,
            'required_tags' => $requiredTags,
        ];

        if ($minBudget !== null) {
            $appliedFilters['min_budget'] = $minBudget;
        }

        if ($allowedCategories !== []) {
            $appliedFilters['allowed_categories'] = $allowedCategories;
        }

        return new CatalogGuardResult(
            interpretedIntent: is_scalar($aiResult['interpreted_intent'] ?? null) ? (string) $aiResult['interpreted_intent'] : '',
            appliedFilters: $appliedFilters,
            items: $verified,
            excludedItems: $excludedItems,
            verifiedCount: $verifiedCount,
            blockedCount: $blockedCount,
            guardHeadline: $guardHeadline,
            guardDetail: $guardDetail,
            blockedSubmissions: $blockedSubmissions,
        );
    }

    /**
     * @param  array<string, mixed>  $candidate
     * @param  list<string>  $requiredTags
     * @param  list<string>  $allowedCategories
     */
    private function evaluateCandidateViolation(
        array $candidate,
        string $priceKey,
        string $stockKey,
        string $tagsKey,
        string $categoryKey,
        ?float $maxBudget,
        ?float $minBudget,
        bool $requireInStock,
        array $requiredTags,
        array $allowedCategories,
        string $symbol,
    ): ?string {
        $price = NumberParser::toFloat($candidate[$priceKey] ?? null);
        $inStock = (bool) ($candidate[$stockKey] ?? true);
        $canonicalTags = $this->normalizeTags(is_array($candidate[$tagsKey] ?? null) ? $candidate[$tagsKey] : []);
        $category = is_string($candidate[$categoryKey] ?? null) ? strtolower(trim($candidate[$categoryKey])) : '';

        if ($allowedCategories !== [] && ($category === '' || ! in_array($category, $allowedCategories, true))) {
            return 'Outside allowed catalog categories';
        }

        if ($maxBudget !== null && $price !== null && $price > $maxBudget) {
            return sprintf('%s%s exceeds %s%s cap', $symbol, number_format($price, 2), $symbol, number_format($maxBudget, 2));
        }

        if ($minBudget !== null && $price !== null && $price < $minBudget) {
            return sprintf('%s%s is below %s%s minimum', $symbol, number_format($price, 2), $symbol, number_format($minBudget, 2));
        }

        if ($requireInStock && ! $inStock) {
            return 'Out of stock / unavailable';
        }

        if ($requiredTags !== [] && array_diff($requiredTags, $canonicalTags) !== []) {
            return 'Missing required specs';
        }

        return null;
    }

    /**
     * @param  array<array-key, mixed>  $tags
     * @return list<string>
     */
    private function normalizeTags(array $tags): array
    {
        $normalized = [];

        foreach ($tags as $tag) {
            if (! is_scalar($tag)) {
                continue;
            }

            $value = strtolower(trim((string) $tag));

            if ($value !== '') {
                $normalized[] = $value;
            }
        }

        return $normalized;
    }
}
