<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Events;

readonly class PiiRedacted
{
    /**
     * @param  list<string>  $detectedTypes
     * @param  list<string>  $placeholders
     */
    public function __construct(
        public int $redactedCount,
        public array $detectedTypes,
        public array $placeholders,
        public string $headline,
    ) {}
}
