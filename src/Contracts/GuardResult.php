<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Contracts;

use Illuminate\Contracts\Support\Arrayable;
use JsonSerializable;

/**
 * @extends Arrayable<string, mixed>
 */
interface GuardResult extends Arrayable, JsonSerializable
{
    /**
     * Determine whether the guardrail check passed cleanly with no violations or blocked items.
     */
    public function passed(): bool;
}
