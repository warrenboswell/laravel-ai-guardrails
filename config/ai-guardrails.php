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
    | 'phone', plus optional 'iban' (mod-97), 'ssn', and 'uk_ni'.
    | Register application-specific regex detectors under 'custom_pii_patterns'
    | (e.g. ['customer_token' => '/\btok_[a-zA-Z0-9]{16,}\b/']).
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
