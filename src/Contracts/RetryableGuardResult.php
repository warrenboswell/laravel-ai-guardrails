<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Contracts;

interface RetryableGuardResult extends GuardResult
{
    /**
     * Build a deterministic self-correction prompt when verification fails, or null when passed.
     */
    public function toRetryPrompt(?string $additionalInstructions = null): ?string;
}
