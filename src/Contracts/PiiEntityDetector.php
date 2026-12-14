<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Contracts;

use SensitiveParameter;

interface PiiEntityDetector
{
    /**
     * Detect unstructured PII entity spans (such as person names, street addresses, or organizations) in text.
     *
     * Returned spans should use UTF-8 character offsets (`start` inclusive, `end` exclusive) when available.
     *
     * @param  list<string>|null  $labels
     * @return list<array{
     *     type: string,
     *     value: string,
     *     start?: int,
     *     end?: int,
     *     score?: float
     * }>
     */
    public function detect(#[SensitiveParameter] string $text, ?array $labels = null): array;
}
