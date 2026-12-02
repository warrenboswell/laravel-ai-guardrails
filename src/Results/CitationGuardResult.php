<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use Countable;
use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

readonly class CitationGuardResult implements Countable, RetryableGuardResult
{
    /**
     * @param  list<array<string, mixed>>  $verifiedCitations
     * @param  list<array{source_id: string, quote: string, reason: string}>  $rejectedCitations
     */
    public function __construct(
        public array $verifiedCitations,
        public array $rejectedCitations,
        public int $verifiedCount,
        public int $rejectedCount,
        public string $headline,
        public string $detail,
    ) {}

    public function count(): int
    {
        return max(0, $this->verifiedCount);
    }

    public function passed(): bool
    {
        return $this->rejectedCount === 0;
    }

    public function hasRejectedCitations(): bool
    {
        return $this->rejectedCount > 0;
    }

    public function toRetryPrompt(?string $additionalInstructions = null): ?string
    {
        if ($this->rejectedCount === 0) {
            return null;
        }

        $rejectedSummary = array_map(
            static fn (array $item): string => sprintf('[%s] "%s" (%s)', $item['source_id'], $item['quote'], $item['reason']),
            $this->rejectedCitations,
        );

        $prompt = sprintf(
            'Citation grounding verification failed (%s): %s Rejected citations: [%s]. Cite only valid source IDs and copy exact verbatim substrings from those source documents without paraphrasing.',
            $this->headline,
            $this->detail,
            implode('; ', $rejectedSummary),
        );

        if ($additionalInstructions !== null && trim($additionalInstructions) !== '') {
            $prompt .= ' '.trim($additionalInstructions);
        }

        return $prompt;
    }

    /**
     * @return array{
     *     verified_citations: list<array<string, mixed>>,
     *     rejected_citations: list<array{source_id: string, quote: string, reason: string}>,
     *     verified_count: int,
     *     rejected_count: int,
     *     headline: string,
     *     detail: string
     * }
     */
    public function toArray(): array
    {
        return [
            'verified_citations' => $this->verifiedCitations,
            'rejected_citations' => $this->rejectedCitations,
            'verified_count' => $this->verifiedCount,
            'rejected_count' => $this->rejectedCount,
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
