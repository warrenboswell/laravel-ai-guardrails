<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Support;

use Closure;
use InvalidArgumentException;
use JsonException;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/**
 * Fail-closed HTTP client for calling a self-hosted ai-guardrails-pii-server instance directly
 * via POST /v1/redact and POST /v1/rehydrate (avoiding local pre-scrubbing NLP context loss on
 * loopback or private Docker networks, while supporting stateless AEAD `sealed` multi-replica
 * rehydration, tenant AAD isolation, and one-way high-risk secret protection).
 */
readonly class RemoteRedactionClient
{
    private string $baseUrl;

    /**
     * @param  Closure(string, array<string, string>, string, float): array{status: int, body: string}|null  $transport
     */
    public function __construct(
        string $baseUrl,
        #[SensitiveParameter]
        private ?string $apiKey = null,
        private float $timeoutSeconds = 10.0,
        private ?Closure $transport = null,
    ) {
        $trimmed = rtrim(trim($baseUrl), '/');

        if ($trimmed === '') {
            throw new InvalidArgumentException('RemoteRedactionClient requires a non-empty base URL.');
        }

        $this->baseUrl = $trimmed;
    }

    /**
     * Redact text remotely with full unmutated hybrid context (deterministic + GLiNER NER).
     *
     * @param  array<string, mixed>  $options  Optional fields (deterministic_types, ner_labels, threshold, label_thresholds, allowlist, coalesce_addresses, propagate_entities, reversible_types, include_token_map, ttl_seconds, one_time)
     * @return array<string, mixed>
     */
    public function redact(
        #[SensitiveParameter] string $text,
        string $mode = 'sealed',
        ?string $tenantId = null,
        array $options = [],
    ): array {
        $payload = array_merge($options, [
            'text' => $text,
            'mode' => $mode,
        ]);

        return $this->postJson('/v1/redact', $payload, $tenantId);
    }

    /**
     * Redact a nested multi-field ticket/conversation array (e.g. subject, body, comments[]) under
     * ONE shared PlaceholderAllocator and ONE sealed_token_map so entity IDs stay consistent across messages.
     *
     * @param  array<array-key, mixed>  $data
     * @param  list<string>  $exceptKeys
     * @param  array<string, mixed>  $options
     * @return array<string, mixed>
     */
    public function redactData(
        #[SensitiveParameter] array $data,
        string $mode = 'sealed',
        ?string $tenantId = null,
        array $exceptKeys = [],
        array $options = [],
    ): array {
        $payload = array_merge($options, [
            'data' => $data,
            'mode' => $mode,
        ]);

        if ($exceptKeys !== []) {
            $payload['except_keys'] = $exceptKeys;
        }

        return $this->postJson('/v1/redact', $payload, $tenantId);
    }

    /**
     * Restore reversible placeholders via POST /v1/rehydrate using a sealed_token_map, session_id, or token_map.
     *
     * @param  array<string, string>|null  $tokenMap
     */
    public function rehydrate(
        string $text,
        ?string $sealedTokenMap = null,
        ?string $sessionId = null,
        #[SensitiveParameter] ?array $tokenMap = null,
        ?string $tenantId = null,
        bool $burn = false,
    ): string {
        $payload = [
            'text' => $text,
        ];

        if ($sealedTokenMap !== null) {
            $payload['sealed_token_map'] = $sealedTokenMap;
        } elseif ($sessionId !== null) {
            $payload['session_id'] = $sessionId;
            $payload['burn'] = $burn;
        } elseif ($tokenMap !== null) {
            $payload['token_map'] = $tokenMap;
        } else {
            throw new InvalidArgumentException('RemoteRedactionClient::rehydrate() requires sealedTokenMap, sessionId, or tokenMap.');
        }

        $decoded = $this->postJson('/v1/rehydrate', $payload, $tenantId);

        if (! isset($decoded['text']) || ! is_string($decoded['text'])) {
            throw new RuntimeException('Remote PII rehydration response omitted text field.');
        }

        return $decoded['text'];
    }

    /**
     * Restore reversible placeholders across a nested structured JSON/array payload via POST /v1/rehydrate.
     *
     * @param  array<array-key, mixed>  $data
     * @param  array<string, string>|null  $tokenMap
     * @param  list<string>  $exceptKeys
     * @return array<array-key, mixed>
     */
    public function rehydrateData(
        array $data,
        ?string $sealedTokenMap = null,
        ?string $sessionId = null,
        #[SensitiveParameter] ?array $tokenMap = null,
        ?string $tenantId = null,
        array $exceptKeys = [],
        bool $burn = false,
    ): array {
        $payload = [
            'data' => $data,
        ];

        if ($exceptKeys !== []) {
            $payload['except_keys'] = $exceptKeys;
        }

        if ($sealedTokenMap !== null) {
            $payload['sealed_token_map'] = $sealedTokenMap;
        } elseif ($sessionId !== null) {
            $payload['session_id'] = $sessionId;
            $payload['burn'] = $burn;
        } elseif ($tokenMap !== null) {
            $payload['token_map'] = $tokenMap;
        } else {
            throw new InvalidArgumentException('RemoteRedactionClient::rehydrateData() requires sealedTokenMap, sessionId, or tokenMap.');
        }

        $decoded = $this->postJson('/v1/rehydrate', $payload, $tenantId);

        if (! isset($decoded['data']) || ! is_array($decoded['data'])) {
            throw new RuntimeException('Remote PII rehydration response omitted data field.');
        }

        return $decoded['data'];
    }

    /**
     * Prevent var_dump(), dd(), and stack renderers from leaking the remote API key.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'base_url' => $this->baseUrl,
            'has_api_key' => $this->apiKey !== null && $this->apiKey !== '',
            'timeout_seconds' => $this->timeoutSeconds,
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function postJson(string $path, array $payload, ?string $tenantId): array
    {
        try {
            $body = json_encode($payload, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('Failed to encode remote PII request payload.', 0, $e);
        }

        $headers = [
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ];

        if ($this->apiKey !== null && $this->apiKey !== '') {
            $headers['Authorization'] = 'Bearer '.$this->apiKey;
        }

        if ($tenantId !== null && trim($tenantId) !== '') {
            $headers['X-Tenant-Id'] = trim($tenantId);
        }

        $url = $this->baseUrl.'/'.ltrim($path, '/');

        try {
            $response = $this->transport !== null
                ? ($this->transport)($url, $headers, $body, $this->timeoutSeconds)
                : $this->sendHttpPost($url, $headers, $body, $this->timeoutSeconds);
        } catch (Throwable $e) {
            throw new RuntimeException('Remote PII service request failed.', 0, $e);
        }

        if ($response['status'] < 200 || $response['status'] >= 300) {
            throw new RuntimeException(sprintf('Remote PII service returned HTTP %d.', $response['status']));
        }

        try {
            $decoded = json_decode($response['body'], true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('Remote PII service returned invalid JSON.', 0, $e);
        }

        if (! is_array($decoded)) {
            throw new RuntimeException('Remote PII service returned a non-object JSON payload.');
        }

        return $decoded;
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
}
