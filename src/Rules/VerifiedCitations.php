<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Rules;

use Closure;
use Illuminate\Contracts\Support\Arrayable;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use JsonSerializable;
use stdClass;
use WarrenBoswell\LaravelAiGuardrails\Guards\CitationGuard;

readonly class VerifiedCitations implements ValidationRule
{
    /**
     * @param  iterable<array-key, string|array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $sources
     */
    public function __construct(
        private iterable $sources,
        private string $sourceIdKey = 'id',
        private string $sourceContentKey = 'content',
        private string $citationSourceKey = 'source_id',
        private string $citationQuoteKey = 'quote',
        private int $minQuoteLength = 8,
        private bool $caseSensitive = false,
        private CitationGuard $guard = new CitationGuard,
        private bool $requireCitations = false,
    ) {}

    /**
     * Validate that every AI-extracted citation references a real source document and contains a verbatim substring.
     *
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_array($value)) {
            $fail("The $attribute must be an array of extracted citations.");

            return;
        }

        /** @var array<int, mixed> $citations */
        $citations = array_values($value);

        $result = $this->guard->verify(
            sources: $this->sources,
            citations: $citations,
            sourceIdKey: $this->sourceIdKey,
            sourceContentKey: $this->sourceContentKey,
            citationSourceKey: $this->citationSourceKey,
            citationQuoteKey: $this->citationQuoteKey,
            minQuoteLength: $this->minQuoteLength,
            caseSensitive: $this->caseSensitive,
        );

        if ($result->hasRejectedCitations()) {
            $fail($result->detail);

            return;
        }

        if ($this->requireCitations && $result->verifiedCount === 0) {
            $fail("The $attribute must include at least one verified citation.");
        }
    }
}
