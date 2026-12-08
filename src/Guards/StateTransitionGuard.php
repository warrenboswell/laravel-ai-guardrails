<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use BackedEnum;
use UnitEnum;
use WarrenBoswell\LaravelAiGuardrails\Results\StateTransitionResult;
use WarrenBoswell\LaravelAiGuardrails\Support\NumberParser;

class StateTransitionGuard
{
    /**
     * Deterministically validate an AI-proposed state machine transition and optional action parameter ceilings/allowlists.
     *
     * @param  array<int|string, list<string|UnitEnum>>  $allowedTransitions
     * @param  array<string, mixed>  $parameters
     * @param  array<string, array{
     *     min?: int|float,
     *     max?: int|float,
     *     allowed?: list<string|int|float|bool|UnitEnum>,
     *     required?: bool
     * }>  $parameterBounds
     */
    public function verify(
        string|UnitEnum $currentState,
        string|UnitEnum $proposedState,
        array $allowedTransitions,
        array $parameters = [],
        array $parameterBounds = [],
        bool $allowNoOp = false,
    ): StateTransitionResult {
        $current = $this->normalizeState($currentState);
        $proposed = $this->normalizeState($proposedState);

        $normalizedMap = [];

        foreach ($allowedTransitions as $fromState => $targets) {
            $normalizedMap[trim((string) $fromState)] = array_values(array_unique(array_map(
                fn (string|UnitEnum $state): string => $this->normalizeState($state),
                $targets,
            )));
        }

        $allowedNext = $normalizedMap[$current] ?? [];
        $violations = [];

        $transitionPermitted = ($allowNoOp && $current === $proposed)
            || in_array($proposed, $allowedNext, true);

        if (! $transitionPermitted) {
            $violations[] = sprintf(
                'Transition from "%s" to "%s" is not permitted.',
                $current,
                $proposed !== '' ? $proposed : '(empty)',
            );
        }

        foreach ($parameterBounds as $paramKey => $rules) {
            $isPresent = array_key_exists($paramKey, $parameters) && $parameters[$paramKey] !== null && $parameters[$paramKey] !== '';

            if (($rules['required'] ?? false) === true && ! $isPresent) {
                $violations[] = sprintf('Required action parameter "%s" is missing.', $paramKey);

                continue;
            }

            if (! $isPresent) {
                continue;
            }

            $rawValue = $parameters[$paramKey];

            if (isset($rules['allowed'])) {
                $allowedValues = array_map(
                    fn (string|int|float|bool|UnitEnum $val): string => $this->formatAllowedValue($val),
                    $rules['allowed'],
                );

                if (! is_scalar($rawValue) && ! $rawValue instanceof UnitEnum) {
                    $violations[] = sprintf(
                        'Parameter "%s" must be a scalar or enum within allowed values [%s].',
                        $paramKey,
                        implode(', ', $allowedValues),
                    );
                } else {
                    $candidateValue = $this->formatAllowedValue($rawValue);

                    if (! in_array($candidateValue, $allowedValues, true)) {
                        $violations[] = sprintf(
                            'Parameter "%s" value "%s" is outside allowed values [%s].',
                            $paramKey,
                            $candidateValue,
                            implode(', ', $allowedValues),
                        );
                    }
                }
            }

            if (isset($rules['min']) || isset($rules['max'])) {
                $numeric = NumberParser::toFloat($rawValue, 4);

                if ($numeric === null) {
                    $violations[] = sprintf('Parameter "%s" must be numeric.', $paramKey);

                    continue;
                }

                if (isset($rules['min']) && $numeric < (float) $rules['min']) {
                    $violations[] = sprintf(
                        'Parameter "%s" (%s) is below minimum %s.',
                        $paramKey,
                        $this->formatNumber($numeric),
                        $this->formatNumber((float) $rules['min']),
                    );
                }

                if (isset($rules['max']) && $numeric > (float) $rules['max']) {
                    $violations[] = sprintf(
                        'Parameter "%s" (%s) exceeds maximum ceiling %s.',
                        $paramKey,
                        $this->formatNumber($numeric),
                        $this->formatNumber((float) $rules['max']),
                    );
                }
            }
        }

        $allowed = $violations === [];
        $headline = $allowed
            ? 'PHP State Transition Guard Passed'
            : 'PHP State Transition Guard Blocked Illegal Action';
        $detail = $allowed
            ? sprintf('Transition "%s" -> "%s" and %d policy bound(s) verified deterministically.', $current, $proposed, count($parameterBounds))
            : implode(' ', $violations);

        return new StateTransitionResult(
            allowed: $allowed,
            currentState: $current,
            proposedState: $proposed,
            allowedNextStates: $allowedNext,
            violations: $violations,
            headline: $headline,
            detail: $detail,
        );
    }

    private function normalizeState(string|UnitEnum $state): string
    {
        if ($state instanceof BackedEnum) {
            return trim((string) $state->value);
        }

        if ($state instanceof UnitEnum) {
            return trim($state->name);
        }

        return trim($state);
    }

    private function formatAllowedValue(string|int|float|bool|UnitEnum $value): string
    {
        if ($value instanceof UnitEnum) {
            return $this->normalizeState($value);
        }

        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        return (string) $value;
    }

    private function formatNumber(float $value): string
    {
        return rtrim(rtrim(number_format($value, 4, '.', ''), '0'), '.');
    }
}
