<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Default Untrusted Prompt Boundary Tag
    |--------------------------------------------------------------------------
    |
    | When wrapping untrusted user or document text before passing it to an LLM,
    | PromptBoundaryGuard strips any spoofed instances of this XML/HTML tag
    | from the payload and encloses the text inside <tag>...</tag>.
    |
    */
    'boundary_tag' => env('AI_GUARDRAILS_BOUNDARY_TAG', 'sandbox_input'),

    /*
    |--------------------------------------------------------------------------
    | Arithmetic Verification Tolerance
    |--------------------------------------------------------------------------
    |
    | Maximum allowed floating-point rounding delta when verifying invoice
    | line-item math, subtotals, discounts, shipping, taxes, and grand totals.
    |
    */
    'arithmetic_tolerance' => (float) env('AI_GUARDRAILS_ARITHMETIC_TOLERANCE', 0.02),

    /*
    |--------------------------------------------------------------------------
    | Default Currency Symbol
    |--------------------------------------------------------------------------
    |
    | Used when formatting human-readable rate-card formula breakdowns and
    | catalog exclusion messages (for example "$", "£", or "€").
    |
    */
    'currency_symbol' => env('AI_GUARDRAILS_CURRENCY_SYMBOL', '$'),

    /*
    |--------------------------------------------------------------------------
    | Outbound PII & Secret Redaction Defaults
    |--------------------------------------------------------------------------
    |
    | Built-in detector types: 'api_key', 'credit_card', 'email', 'ipv4',
    | 'phone', plus optional 'iban' (mod-97), 'ssn', 'uk_ni',
    | 'de_steuer_id' (ISO 7064 mod 11,10), 'de_svnr' (weighted mod-10),
    | and 'fr_nir' (INSEE mod-97). Register application-specific regex
    | detectors under 'custom_pii_patterns' (e.g.
    | ['customer_token' => '/\btok_[a-zA-Z0-9]{16,}\b/']).
    |
    */
    'pii_types' => [
        'api_key',
        'credit_card',
        'email',
        'ipv4',
        'phone',
    ],

    'custom_pii_patterns' => [],

    /*
    |--------------------------------------------------------------------------
    | Optional Self-Hosted Neural PII Service (GLiNER / External NER)
    |--------------------------------------------------------------------------
    |
    | When 'url' is set (for example http://pii-shield:8080), PiiRedactionGuard
    | runs a second pass against your self-hosted NER appliance after Pass-1
    | deterministic PHP redaction to catch unstructured names, street addresses,
    | organizations, and dates of birth across EN/DE/FR/ES/IT/PT. Leave 'url'
    | null to run 100% locally in pure PHP with zero network I/O.
    |
    */
    'pii_service' => [
        'url' => env('AI_GUARDRAILS_PII_SERVICE_URL'),
        'api_key' => env('AI_GUARDRAILS_PII_SERVICE_KEY'),
        'detect_path' => env('AI_GUARDRAILS_PII_SERVICE_DETECT_PATH', '/v1/detect'),
        'threshold' => (float) env('AI_GUARDRAILS_PII_SERVICE_THRESHOLD', 0.38),
        'timeout' => (float) env('AI_GUARDRAILS_PII_SERVICE_TIMEOUT', 3.0),
        'fail_mode' => env('AI_GUARDRAILS_PII_SERVICE_FAIL_MODE', 'fail_closed'),
        'labels' => [
            'person',
            'organization',
            'address',
            'full address',
            'postal code',
            'date of birth',
            'passport number',
            'identity card number',
            "driver's license number",
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Outbound URL & SSRF Guard Defaults
    |--------------------------------------------------------------------------
    |
    | Configure default allowed domains (empty array permits any public HTTPS/HTTP
    | host that is not a private/loopback/metadata SSRF IP) and whether external
    | Markdown/HTML image beacons (![...](https://...)) are blocked by default.
    |
    */
    'allowed_url_domains' => [],

    'block_markdown_images' => (bool) env('AI_GUARDRAILS_BLOCK_MARKDOWN_IMAGES', true),

    /*
    |--------------------------------------------------------------------------
    | Observability Events
    |--------------------------------------------------------------------------
    |
    | When enabled, AiGuardrails dispatches lightweight GuardrailPassed,
    | GuardrailFailed, and PiiRedacted events via Laravel's event dispatcher
    | for telemetry in Laravel Pulse, Nightwatch, Telescope, or custom listeners.
    |
    */
    'dispatch_events' => (bool) env('AI_GUARDRAILS_DISPATCH_EVENTS', false),

    /*
    |--------------------------------------------------------------------------
    | Named Rate Cards
    |--------------------------------------------------------------------------
    |
    | Optional rate cards used by RateCardQuoteGuard when no inline $rateCard
    | array is passed at runtime. Define a 'default' key or named cards that
    | you can reference via AiGuardrails::calculateQuote(..., rateCardName: '...').
    |
    */
    'rate_cards' => [],

];
