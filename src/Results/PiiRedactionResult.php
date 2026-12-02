<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use SensitiveParameter;
use WarrenBoswell\LaravelAiGuardrails\Contracts\GuardResult;

readonly class PiiRedactionResult implements GuardResult
{
    /**
     * @param  array<string, string>  $tokenMap
     * @param  list<string>  $detectedTypes
     */
    public function __construct(
        public string $redactedText,
        public int $redactedCount,
        #[SensitiveParameter]
        public array $tokenMap,
        public array $detectedTypes,
        public string $headline,
        public string $detail,
    ) {}

    /**
     * Determine whether the input passed cleanly with zero detected PII or secret tokens.
     */
    public function passed(): bool
    {
        return $this->redactedCount === 0;
    }

    /**
     * Determine whether any PII or secret tokens were redacted.
     */
    public function hasRedactions(): bool
    {
        return $this->redactedCount > 0;
    }

    /**
     * Deterministically restore redacted placeholders (such as [EMAIL_1]) in an LLM string response.
     */
    public function rehydrate(string $text): string
    {
        if ($this->tokenMap === []) {
            return $text;
        }

        return strtr($text, $this->tokenMap);
    }

    /**
     * Recursively restore redacted placeholders across structured JSON/array outputs, skipping excluded keys.
     *
     * @param  array<array-key, mixed>  $data
     * @param  list<string>  $exceptKeys
     * @return array<array-key, mixed>
     */
    public function rehydrateArray(array $data, array $exceptKeys = []): array
    {
        if ($this->tokenMap === []) {
            return $data;
        }

        $rehydrated = [];

        foreach ($data as $key => $value) {
            if (is_string($key) && in_array($key, $exceptKeys, true)) {
                $rehydrated[$key] = $value;

                continue;
            }

            if (is_string($value)) {
                $rehydrated[$key] = strtr($value, $this->tokenMap);
            } elseif (is_array($value)) {
                $rehydrated[$key] = $this->rehydrateArray($value, $exceptKeys);
            } else {
                $rehydrated[$key] = $value;
            }
        }

        return $rehydrated;
    }

    /**
     * Convert the redaction audit result to a log-safe array (omits raw secret values from tokenMap).
     *
     * @return array{
     *     redacted_text: string,
     *     redacted_count: int,
     *     detected_types: list<string>,
     *     placeholders: list<string>,
     *     headline: string,
     *     detail: string
     * }
     */
    public function toArray(): array
    {
        return [
            'redacted_text' => $this->redactedText,
            'redacted_count' => $this->redactedCount,
            'detected_types' => $this->detectedTypes,
            'placeholders' => array_keys($this->tokenMap),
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

    /**
     * Prevent var_dump(), dd(), and exception stack renderers from leaking raw secret values in tokenMap.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
