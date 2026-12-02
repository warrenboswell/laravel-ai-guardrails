<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Events;

use WarrenBoswell\LaravelAiGuardrails\Contracts\GuardResult;

readonly class GuardrailPassed
{
    public function __construct(
        public string $guard,
        public GuardResult $result,
    ) {}
}
