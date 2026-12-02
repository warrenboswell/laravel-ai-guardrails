<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Rules;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use WarrenBoswell\LaravelAiGuardrails\Guards\PiiRedactionGuard;

readonly class NoUnredactedPii implements ValidationRule
{
    /**
     * @param  list<string>|null  $types
     */
    public function __construct(
        private ?array $types = null,
        private ?PiiRedactionGuard $guard = null,
    ) {}

    /**
     * Validate that a string or nested array payload contains zero unredacted PII or secret tokens.
     *
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     *
     * @throws BindingResolutionException
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) && ! is_array($value)) {
            $fail("The $attribute must be a string or array to inspect for unredacted PII.");

            return;
        }

        $text = is_string($value) ? $value : $this->flattenStrings($value);
        $result = $this->resolveGuard()->redact($text, $this->types);

        if ($result->hasRedactions()) {
            $fail(sprintf(
                'The %s contains %d unredacted sensitive token(s) across [%s].',
                $attribute,
                $result->redactedCount,
                implode(', ', $result->detectedTypes),
            ));
        }
    }

    /**
     * @throws BindingResolutionException
     */
    private function resolveGuard(): PiiRedactionGuard
    {
        if ($this->guard !== null) {
            return $this->guard;
        }

        $container = Container::getInstance();

        if ($container->bound(PiiRedactionGuard::class)) {
            return $container->make(PiiRedactionGuard::class);
        }

        return new PiiRedactionGuard;
    }

    /**
     * @param  array<array-key, mixed>  $values
     */
    private function flattenStrings(array $values): string
    {
        $segments = [];

        foreach ($values as $entry) {
            if (is_string($entry) && $entry !== '') {
                $segments[] = $entry;
            } elseif (is_array($entry)) {
                $nested = $this->flattenStrings($entry);

                if ($nested !== '') {
                    $segments[] = $nested;
                }
            }
        }

        return implode("\n", $segments);
    }
}
