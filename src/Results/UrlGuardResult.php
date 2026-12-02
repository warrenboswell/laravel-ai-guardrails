<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Results;

use WarrenBoswell\LaravelAiGuardrails\Contracts\RetryableGuardResult;

readonly class UrlGuardResult implements RetryableGuardResult
{
    /**
     * @param  list<string>  $validUrls
     * @param  list<array{url: string, reason: string}>  $blockedUrls
     */
    public function __construct(
        public string $sanitizedText,
        public array $validUrls,
        public array $blockedUrls,
        public int $blockedCount,
        public string $headline,
        public string $detail,
    ) {}

    public function passed(): bool
    {
        return $this->blockedCount === 0;
    }

    public function hasViolations(): bool
    {
        return $this->blockedCount > 0;
    }

    public function toRetryPrompt(?string $additionalInstructions = null): ?string
    {
        if ($this->blockedCount === 0) {
            return null;
        }

        $violations = array_map(
            static fn (array $entry): string => sprintf('%s (%s)', $entry['url'], $entry['reason']),
            $this->blockedUrls,
        );

        $prompt = sprintf(
            'URL safety verification failed (%s): %s Blocked URLs: [%s]. Remove external Markdown images, unsafe URI schemes, private/internal hosts, and unapproved or hallucinated URLs.',
            $this->headline,
            $this->detail,
            implode('; ', $violations),
        );

        if ($additionalInstructions !== null && trim($additionalInstructions) !== '') {
            $prompt .= ' '.trim($additionalInstructions);
        }

        return $prompt;
    }

    /**
     * @return array{
     *     sanitized_text: string,
     *     valid_urls: list<string>,
     *     blocked_urls: list<array{url: string, reason: string}>,
     *     blocked_count: int,
     *     headline: string,
     *     detail: string
     * }
     */
    public function toArray(): array
    {
        return [
            'sanitized_text' => $this->sanitizedText,
            'valid_urls' => $this->validUrls,
            'blocked_urls' => $this->blockedUrls,
            'blocked_count' => $this->blockedCount,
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
