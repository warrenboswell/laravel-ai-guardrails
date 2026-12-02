<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use Countable;
use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

readonly class CanonicalGroundResult implements Countable, RetryableGuardResult
{
    /**
     * @param  list<array<string, mixed>>  $items
     * @param  list<string>  $strippedIds
     * @param  list<string>  $duplicateIds
     */
    public function __construct(
        public array $items,
        public int $verifiedCount,
        public int $strippedCount,
        public array $strippedIds,
        public array $duplicateIds,
        public string $headline,
        public string $detail,
    ) {}

    public function count(): int
    {
        return max(0, $this->verifiedCount);
    }

    /**
     * Determine whether all AI-selected IDs existed verbatim in the canonical dataset with no duplicates.
     */
    public function passed(): bool
    {
        return $this->strippedCount === 0 && $this->duplicateIds === [];
    }

    public function hasStrippedRecords(): bool
    {
        return $this->strippedCount > 0;
    }

    public function hasDuplicates(): bool
    {
        return $this->duplicateIds !== [];
    }

    /**
     * Build a deterministic self-correction prompt when invalid or duplicate record IDs were stripped.
     */
    public function toRetryPrompt(?string $additionalInstructions = null): ?string
    {
        if ($this->passed()) {
            return null;
        }

        $parts = [
            sprintf('Canonical record verification failed (%s): %s', $this->headline, $this->detail),
        ];

        if ($this->strippedIds !== []) {
            $parts[] = sprintf('Invalid/hallucinated IDs rejected: [%s].', implode(', ', $this->strippedIds));
        }

        if ($this->duplicateIds !== []) {
            $parts[] = sprintf('Duplicate IDs rejected: [%s].', implode(', ', $this->duplicateIds));
        }

        $parts[] = 'Return only unique record IDs that exist verbatim in the provided canonical dataset.';

        if ($additionalInstructions !== null && trim($additionalInstructions) !== '') {
            $parts[] = trim($additionalInstructions);
        }

        return implode(' ', $parts);
    }

    /**
     * @return array{
     *     items: list<array<string, mixed>>,
     *     verified_count: int,
     *     stripped_count: int,
     *     stripped_ids: list<string>,
     *     duplicate_ids: list<string>,
     *     headline: string,
     *     detail: string
     * }
     */
    public function toArray(): array
    {
        return [
            'items' => $this->items,
            'verified_count' => $this->verifiedCount,
            'stripped_count' => $this->strippedCount,
            'stripped_ids' => $this->strippedIds,
            'duplicate_ids' => $this->duplicateIds,
            'headline' => $this->headline,
            'detail' => $this->detail,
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
