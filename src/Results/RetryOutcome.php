<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use WarrenBoswell\LaravelAiGuardrails\Contracts\GuardResult;
use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

/**
 * @template TPayload
 * @template TResult of RetryableGuardResult
 */
readonly class RetryOutcome implements GuardResult
{
    /**
     * @param  TPayload  $payload
     * @param  TResult  $result
     * @param  list<string>  $retryPrompts
     */
    public function __construct(
        public mixed $payload,
        public RetryableGuardResult $result,
        public int $attempts,
        public array $retryPrompts = [],
    ) {}

    public function passed(): bool
    {
        return $this->result->passed();
    }

    public function retried(): bool
    {
        return $this->attempts > 1;
    }

    /**
     * @return array{
     *     passed: bool,
     *     attempts: int,
     *     retry_prompts: list<string>,
     *     result: array<string, mixed>,
     *     payload: mixed
     * }
     */
    public function toArray(): array
    {
        return [
            'passed' => $this->passed(),
            'attempts' => $this->attempts,
            'retry_prompts' => $this->retryPrompts,
            'result' => $this->result->toArray(),
            'payload' => $this->payload,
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
