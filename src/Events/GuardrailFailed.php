<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Events;

use WarrenBoswell\LaravelAiGuardrails\Contracts\GuardResult;

readonly class GuardrailFailed
{
    public function __construct(
        public string $guard,
        public GuardResult $result,
        public ?string $retryPrompt = null,
    ) {}
}
