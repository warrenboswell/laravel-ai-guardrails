<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

readonly class StateTransitionResult implements RetryableGuardResult
{
    /**
     * @param  list<string>  $allowedNextStates
     * @param  list<string>  $violations
     */
    public function __construct(
        public bool $allowed,
        public string $currentState,
        public string $proposedState,
        public array $allowedNextStates,
        public array $violations,
        public string $headline,
        public string $detail,
    ) {}

    public function passed(): bool
    {
        return $this->allowed;
    }

    public function denied(): bool
    {
        return ! $this->allowed;
    }

    public function toRetryPrompt(?string $additionalInstructions = null): ?string
    {
        if ($this->allowed) {
            return null;
        }

        $allowedList = $this->allowedNextStates !== []
            ? implode(', ', $this->allowedNextStates)
            : '(none — terminal state)';

        $prompt = sprintf(
            'State transition / policy verification failed (%s): %s Valid next states from "%s" are: [%s]. Propose only a permitted state transition and parameter values within policy bounds.',
            $this->headline,
            implode(' ', $this->violations),
            $this->currentState,
            $allowedList,
        );

        if ($additionalInstructions !== null && trim($additionalInstructions) !== '') {
            $prompt .= ' '.trim($additionalInstructions);
        }

        return $prompt;
    }

    /**
     * @return array{
     *     allowed: bool,
     *     current_state: string,
     *     proposed_state: string,
     *     allowed_next_states: list<string>,
     *     violations: list<string>,
     *     headline: string,
     *     detail: string
     * }
     */
    public function toArray(): array
    {
        return [
            'allowed' => $this->allowed,
            'current_state' => $this->currentState,
            'proposed_state' => $this->proposedState,
            'allowed_next_states' => $this->allowedNextStates,
            'violations' => $this->violations,
            'headline' => $this->headline,
            'detail' => $this->detail,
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
