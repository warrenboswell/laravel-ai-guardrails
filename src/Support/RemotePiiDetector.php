<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Support;

use Closure;
use InvalidArgumentException;
use JsonException;
use RuntimeException;
use SensitiveParameter;
use Throwable;
use WarrenBoswell\LaravelAiGuardrails\Contracts\PiiEntityDetector;

readonly class RemotePiiDetector implements PiiEntityDetector
{
    public const FAIL_OPEN = 'fail_open';

    public const FAIL_CLOSED = 'fail_closed';

    private string $endpoint;

    /**
     * @param  Closure(string, array<string, string>, string, float): array{status: int, body: string}|null  $transport
     */
    public function __construct(
        string $baseUrl,
        #[SensitiveParameter]
        private ?string $apiKey = null,
        private float $threshold = 0.38,
        private float $timeoutSeconds = 3.0,
        private string $failMode = self::FAIL_CLOSED,
        string $detectPath = '/v1/detect',
        private ?Closure $transport = null,
    ) {
        $trimmedUrl = rtrim(trim($baseUrl), '/');

        if ($trimmedUrl === '') {
            throw new InvalidArgumentException('RemotePiiDetector requires a non-empty base URL.');
        }

        if (! in_array($this->failMode, [self::FAIL_OPEN, self::FAIL_CLOSED], true)) {
            throw new InvalidArgumentException("Invalid RemotePiiDetector fail mode [$this->failMode]. Expected 'fail_open' or 'fail_closed'.");
        }

        $normalizedPath = '/'.ltrim(trim($detectPath), '/');
        $this->endpoint = $trimmedUrl.$normalizedPath;
    }

    /**
     * Send already-scrubbed text to a self-hosted PII NER service and return normalized entity spans.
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
    public function detect(#[SensitiveParameter] string $text, ?array $labels = null): array
    {
        if (trim($text) === '') {
            return [];
        }

        $payload = [
            'text' => $text,
            'threshold' => max(0.0, min(1.0, $this->threshold)),
        ];

        if ($labels !== null && $labels !== []) {
            $payload['labels'] = array_values(array_unique($labels));
        }

        try {
            $body = json_encode($payload, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            return $this->handleFailure('Failed to encode PII detection request payload.', $e);
        }

        $headers = [
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ];

        if ($this->apiKey !== null && $this->apiKey !== '') {
            $headers['Authorization'] = 'Bearer '.$this->apiKey;
        }

        try {
            $response = $this->transport !== null
                ? ($this->transport)($this->endpoint, $headers, $body, $this->timeoutSeconds)
                : $this->sendHttpPost($this->endpoint, $headers, $body, $this->timeoutSeconds);
        } catch (Throwable $e) {
            return $this->handleFailure('Remote PII service request failed.', $e);
        }

        if ($response['status'] < 200 || $response['status'] >= 300) {
            return $this->handleFailure(sprintf('Remote PII service returned HTTP %d.', $response['status']));
        }

        try {
            $decoded = json_decode($response['body'], true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            return $this->handleFailure('Remote PII service returned invalid JSON.', $e);
        }

        if (! is_array($decoded)) {
            return $this->handleFailure('Remote PII service returned a non-object JSON payload.');
        }

        $rawEntities = $decoded['entities'] ?? null;

        if (! is_array($rawEntities)) {
            return $this->handleFailure('Remote PII service response omitted an entities array.');
        }

        return $this->normalizeEntities($rawEntities);
    }

    /**
     * Prevent var_dump(), dd(), and exception stack renderers from leaking the remote API key.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'endpoint' => $this->endpoint,
            'has_api_key' => $this->apiKey !== null && $this->apiKey !== '',
            'threshold' => $this->threshold,
            'timeout_seconds' => $this->timeoutSeconds,
            'fail_mode' => $this->failMode,
        ];
    }

    /**
     * @param  array<array-key, mixed>  $rawEntities
     * @return list<array{
     *     type: string,
     *     value: string,
     *     start?: int,
     *     end?: int,
     *     score?: float
     * }>
     */
    private function normalizeEntities(array $rawEntities): array
    {
        $entities = [];

        foreach ($rawEntities as $item) {
            if (! is_array($item)) {
                continue;
            }

            $type = $item['type'] ?? $item['label'] ?? null;
            $value = $item['value'] ?? $item['text'] ?? null;

            if (! is_string($type) || trim($type) === '' || ! is_string($value) || $value === '') {
                continue;
            }

            $entity = [
                'type' => trim($type),
                'value' => $value,
            ];

            if (isset($item['start']) && is_int($item['start']) && isset($item['end']) && is_int($item['end'])) {
                $entity['start'] = $item['start'];
                $entity['end'] = $item['end'];
            }

            if (isset($item['score']) && is_numeric($item['score'])) {
                $entity['score'] = (float) $item['score'];
            }

            $entities[] = $entity;
        }

        return $entities;
    }

    /**
     * @param  array<string, string>  $headers
     * @return array{status: int, body: string}
     */
    private function sendHttpPost(string $url, array $headers, string $body, float $timeoutSeconds): array
    {
        $clampedTimeout = max(0.1, $timeoutSeconds);

        if (function_exists('curl_init')) {
            $ch = curl_init($url);

            if ($ch === false) {
                throw new RuntimeException('Unable to initialize cURL session.');
            }

            $curlHeaders = [];

            foreach ($headers as $name => $value) {
                $curlHeaders[] = "$name: $value";
            }

            $timeoutMs = max(100, (int) round($clampedTimeout * 1000));

            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => $curlHeaders,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_TIMEOUT_MS => $timeoutMs,
                CURLOPT_CONNECTTIMEOUT_MS => min($timeoutMs, 2000),
            ]);

            $rawBody = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $error = curl_error($ch);
            curl_close($ch);

            if (! is_string($rawBody)) {
                throw new RuntimeException($error !== '' ? $error : 'cURL request failed.');
            }

            return [
                'status' => $status,
                'body' => $rawBody,
            ];
        }

        $headerLines = [];

        foreach ($headers as $name => $value) {
            $headerLines[] = "$name: $value";
        }

        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $headerLines),
                'content' => $body,
                'timeout' => $clampedTimeout,
                'ignore_errors' => true,
                'follow_location' => 0,
            ],
        ]);

        $rawBody = @file_get_contents($url, false, $context);

        if (! is_string($rawBody)) {
            throw new RuntimeException('HTTP stream request to remote PII service failed.');
        }

        $status = 0;

        /** @var list<string> $responseHeaders */
        $responseHeaders = function_exists('http_get_last_response_headers')
            ? (http_get_last_response_headers() ?? [])
            : $http_response_header;

        if (isset($responseHeaders[0]) && preg_match('/\s(\d{3})\b/', $responseHeaders[0], $matches) === 1) {
            $status = (int) $matches[1];
        }

        return [
            'status' => $status,
            'body' => $rawBody,
        ];
    }

    /**
     * @return list<array{
     *     type: string,
     *     value: string,
     *     start?: int,
     *     end?: int,
     *     score?: float
     * }>
     */
    private function handleFailure(string $reason, ?Throwable $previous = null): array
    {
        if ($this->failMode === self::FAIL_CLOSED) {
            throw new RuntimeException($reason, 0, $previous);
        }

        return [];
    }
}
