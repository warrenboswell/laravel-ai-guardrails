<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

readonly class ArithmeticAuditResult implements RetryableGuardResult
{
    /**
     * @param  list<array{type: string, message: string, expected: float, actual: float, discrepancy: float}>  $violations
     */
    public function __construct(
        public string $status,
        public string $headline,
        public string $detail,
        public ?float $computedTotal = null,
        public ?float $extractedTotal = null,
        public ?float $lineItemsSum = null,
        public ?float $discrepancy = null,
        public array $violations = [],
    ) {}

    /**
     * Determine whether no arithmetic mismatch occurred (passes for 'verified' and 'not_applicable').
     */
    public function passed(): bool
    {
        return ! $this->hasMismatch();
    }

    /**
     * Determine whether the arithmetic check passed deterministically.
     */
    public function verified(): bool
    {
        return $this->status === 'verified';
    }

    /**
     * Determine whether an arithmetic or line-item mismatch was caught.
     */
    public function hasMismatch(): bool
    {
        return $this->status === 'mismatch';
    }

    /**
     * Build a deterministic self-correction prompt when arithmetic verification fails.
     */
    public function toRetryPrompt(?string $additionalInstructions = null): ?string
    {
        if (! $this->hasMismatch()) {
            return null;
        }

        $detailSummary = count($this->violations) > 1
            ? implode(' ', array_map(static fn (array $v): string => $v['message'], $this->violations))
            : $this->detail;

        $prompt = sprintf(
            'Arithmetic verification failed (%s): %s Re-inspect the source document, recalculate the exact figures without rounding drift, and return the corrected JSON payload.',
            $this->headline,
            $detailSummary,
        );

        if ($additionalInstructions !== null && trim($additionalInstructions) !== '') {
            $prompt .= ' '.trim($additionalInstructions);
        }

        return $prompt;
    }

    /**
     * Convert the audit result to the canonical array shape.
     *
     * @return array{
     *     status: string,
     *     headline: string,
     *     detail: string,
     *     computed_total: float|null,
     *     extracted_total: float|null,
     *     line_items_sum: float|null,
     *     discrepancy: float|null,
     *     violations: list<array{type: string, message: string, expected: float, actual: float, discrepancy: float}>
     * }
     */
    public function toArray(): array
    {
        return [
            'status' => $this->status,
            'headline' => $this->headline,
            'detail' => $this->detail,
            'computed_total' => $this->computedTotal,
            'extracted_total' => $this->extractedTotal,
            'line_items_sum' => $this->lineItemsSum,
            'discrepancy' => $this->discrepancy,
            'violations' => $this->violations,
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
