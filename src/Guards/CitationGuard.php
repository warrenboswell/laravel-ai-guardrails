<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use Illuminate\Contracts\Support\Arrayable;
use JsonSerializable;
use stdClass;
use WarrenBoswell\LaravelAiGuardrails\Results\CitationGuardResult;
use WarrenBoswell\LaravelAiGuardrails\Support\RecordNormalizer;

class CitationGuard
{
    /**
     * Deterministically verify that AI-extracted citations reference real source documents and contain verbatim substrings.
     *
     * @param  iterable<array-key, string|array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $sources
     * @param  array<int, mixed>  $citations
     */
    public function verify(
        iterable $sources,
        array $citations,
        string $sourceIdKey = 'id',
        string $sourceContentKey = 'content',
        string $citationSourceKey = 'source_id',
        string $citationQuoteKey = 'quote',
        int $minQuoteLength = 8,
        bool $caseSensitive = false,
    ): CitationGuardResult {
        $normalizedSources = $this->indexSources($sources, $sourceIdKey, $sourceContentKey, $caseSensitive);

        $verified = [];
        /** @var list<array{source_id: string, quote: string, reason: string}> $rejected */
        $rejected = [];

        foreach ($citations as $rawCitation) {
            $citation = RecordNormalizer::toArray($rawCitation);

            if ($citation === null) {
                $rejected[] = [
                    'source_id' => '(invalid)',
                    'quote' => is_scalar($rawCitation) ? trim((string) $rawCitation) : '',
                    'reason' => 'Malformed citation entry (expected array or object)',
                ];

                continue;
            }

            $rawSourceId = $citation[$citationSourceKey] ?? $citation[$sourceIdKey] ?? null;
            $sourceId = is_scalar($rawSourceId) ? trim((string) $rawSourceId) : '';

            $rawQuote = $citation[$citationQuoteKey] ?? null;
            $quote = is_scalar($rawQuote) ? trim((string) $rawQuote) : '';

            if ($sourceId === '') {
                $rejected[] = [
                    'source_id' => '(missing)',
                    'quote' => $quote,
                    'reason' => 'Missing citation source ID',
                ];

                continue;
            }

            if (! isset($normalizedSources[$sourceId])) {
                $rejected[] = [
                    'source_id' => $sourceId,
                    'quote' => $quote,
                    'reason' => 'Non-existent / hallucinated source document ID',
                ];

                continue;
            }

            $normalizedQuote = $this->normalizeQuoteCandidate($quote, $caseSensitive);

            if (mb_strlen($normalizedQuote, 'UTF-8') < max(1, $minQuoteLength)) {
                $rejected[] = [
                    'source_id' => $sourceId,
                    'quote' => $quote,
                    'reason' => sprintf('Quote shorter than minimum %d-character grounding threshold', max(1, $minQuoteLength)),
                ];

                continue;
            }

            if (! str_contains($normalizedSources[$sourceId], $normalizedQuote)) {
                $rejected[] = [
                    'source_id' => $sourceId,
                    'quote' => $quote,
                    'reason' => 'Fabricated or non-verbatim quote not found in cited source',
                ];

                continue;
            }

            $verified[] = $citation;
        }

        $verifiedCount = count($verified);
        $rejectedCount = count($rejected);

        $headline = $rejectedCount > 0
            ? "PHP Citation Guard Stripped $rejectedCount Ungrounded Quote(s)"
            : 'PHP Citation Grounding Passed';
        $detail = sprintf(
            '%d verbatim citation(s) verified against source text; %d fabricated or misattributed citation(s) rejected.',
            $verifiedCount,
            $rejectedCount,
        );

        return new CitationGuardResult(
            verifiedCitations: $verified,
            rejectedCitations: $rejected,
            verifiedCount: $verifiedCount,
            rejectedCount: $rejectedCount,
            headline: $headline,
            detail: $detail,
        );
    }

    /**
     * @param  iterable<array-key, string|array<string, mixed>|Arrayable<string, mixed>|stdClass|JsonSerializable>  $sources
     * @return array<string, string>
     */
    private function indexSources(
        iterable $sources,
        string $sourceIdKey,
        string $sourceContentKey,
        bool $caseSensitive,
    ): array {
        $indexed = [];

        foreach ($sources as $key => $source) {
            if (is_string($source)) {
                $id = trim((string) $key);

                if ($id !== '') {
                    $indexed[$id] = $this->normalizeText($source, $caseSensitive);
                }

                continue;
            }

            $record = RecordNormalizer::toArray($source);

            if ($record === null) {
                continue;
            }

            $rawId = $record[$sourceIdKey] ?? null;
            $rawContent = $record[$sourceContentKey] ?? null;
            $id = is_scalar($rawId) ? trim((string) $rawId) : '';
            $content = is_scalar($rawContent) ? (string) $rawContent : '';

            if ($id !== '') {
                $indexed[$id] = $this->normalizeText($content, $caseSensitive);
            }
        }

        return $indexed;
    }

    private function normalizeQuoteCandidate(string $quote, bool $caseSensitive): string
    {
        $normalized = $this->normalizeText($quote, $caseSensitive);
        // Strip outer ellipses and wrapping quotation marks in either order (e.g. '..."quote"...' or '"...quote..."').
        $withoutOuterEllipses = preg_replace('/^(?:\.{3}|…)\s*|\s*(?:\.{3}|…)$/u', '', $normalized) ?? $normalized;
        $trimmedQuotes = trim($withoutOuterEllipses, "\"'");
        $trimmedEllipses = preg_replace('/^(?:\.{3}|…)\s*|\s*(?:\.{3}|…)$/u', '', $trimmedQuotes) ?? $trimmedQuotes;

        return trim($trimmedEllipses);
    }

    private function normalizeText(string $text, bool $caseSensitive): string
    {
        $replaced = str_replace(
            ["\u{201C}", "\u{201D}", "\u{201E}", "\u{00AB}", "\u{00BB}", "\u{2018}", "\u{2019}", "\u{201A}", "\u{2013}", "\u{2014}", "\u{2212}", "\u{00A0}", "\u{202F}"],
            ['"', '"', '"', '"', '"', "'", "'", "'", '-', '-', '-', ' ', ' '],
            $text,
        );

        $collapsed = preg_replace('/\s+/u', ' ', $replaced) ?? $replaced;
        $trimmed = trim($collapsed);

        return $caseSensitive ? $trimmed : mb_strtolower($trimmed, 'UTF-8');
    }
}
