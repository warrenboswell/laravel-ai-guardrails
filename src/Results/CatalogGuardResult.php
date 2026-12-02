<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use Countable;
use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

readonly class CatalogGuardResult implements Countable, RetryableGuardResult
{
    /**
     * @param  array<string, mixed>  $appliedFilters
     * @param  list<array<string, mixed>>  $items
     * @param  list<array{name: string, price: float|null, reason: string}>  $excludedItems
     * @param  list<array{id: string, reason: string}>  $blockedSubmissions
     */
    public function __construct(
        public string $interpretedIntent,
        public array $appliedFilters,
        public array $items,
        public array $excludedItems,
        public int $verifiedCount,
        public int $blockedCount,
        public string $guardHeadline,
        public string $guardDetail,
        public array $blockedSubmissions = [],
    ) {}

    public function count(): int
    {
        return max(0, $this->verifiedCount);
    }

    /**
     * Determine whether zero AI-selected catalog candidates violated canonical ID, budget, stock, or tag bounds.
     */
    public function passed(): bool
    {
        return $this->blockedCount === 0;
    }

    public function hasBlockedItems(): bool
    {
        return $this->blockedCount > 0;
    }

    /**
     * Build a deterministic self-correction prompt when out-of-bounds or hallucinated catalog items were blocked.
     */
    public function toRetryPrompt(?string $additionalInstructions = null): ?string
    {
        if ($this->blockedCount === 0) {
            return null;
        }

        $prompt = sprintf(
            'Catalog constraint verification failed (%s): %s',
            $this->guardHeadline,
            $this->guardDetail,
        );

        if ($this->blockedSubmissions !== []) {
            $rejected = array_map(
                static fn (array $submission): string => sprintf('%s (%s)', $submission['id'], $submission['reason']),
                $this->blockedSubmissions,
            );
            $prompt .= sprintf(' Rejected AI selections: [%s].', implode('; ', $rejected));
        }

        if ($this->excludedItems !== []) {
            $exclusions = array_map(
                static fn (array $item): string => sprintf('%s (%s)', $item['name'], $item['reason']),
                $this->excludedItems,
            );
            $prompt .= sprintf(' Excluded candidates: [%s].', implode('; ', $exclusions));
        }

        $prompt .= ' Select only canonical catalog items that satisfy all budget, stock, category, and tag constraints.';

        if ($additionalInstructions !== null && trim($additionalInstructions) !== '') {
            $prompt .= ' '.trim($additionalInstructions);
        }

        return $prompt;
    }

    /**
     * Convert the catalog guard result to the canonical array shape.
     *
     * @return array{
     *     interpreted_intent: string,
     *     applied_filters: array<string, mixed>,
     *     items: list<array<string, mixed>>,
     *     excluded_items: list<array{name: string, price: float|null, reason: string}>,
     *     blocked_submissions: list<array{id: string, reason: string}>,
     *     verified_count: int,
     *     blocked_count: int,
     *     guard_headline: string,
     *     guard_detail: string
     * }
     */
    public function toArray(): array
    {
        return [
            'interpreted_intent' => $this->interpretedIntent,
            'applied_filters' => $this->appliedFilters,
            'items' => $this->items,
            'excluded_items' => $this->excludedItems,
            'blocked_submissions' => $this->blockedSubmissions,
            'verified_count' => $this->verifiedCount,
            'blocked_count' => $this->blockedCount,
            'guard_headline' => $this->guardHeadline,
            'guard_detail' => $this->guardDetail,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
