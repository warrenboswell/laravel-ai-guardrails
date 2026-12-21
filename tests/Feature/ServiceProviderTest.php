<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Validator;
use WarrenBoswell\LaravelAiGuardrails\AiGuardrails as AiGuardrailsManager;
use WarrenBoswell\LaravelAiGuardrails\Contracts\PiiEntityDetector;
use WarrenBoswell\LaravelAiGuardrails\Events\GuardrailFailed;
use WarrenBoswell\LaravelAiGuardrails\Events\GuardrailPassed;
use WarrenBoswell\LaravelAiGuardrails\Events\PiiRedacted;
use WarrenBoswell\LaravelAiGuardrails\Facades\AiGuardrails;
use WarrenBoswell\LaravelAiGuardrails\Guards\ArithmeticGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\CitationGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\ConstrainedCatalogGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\PiiRedactionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\PromptBoundaryGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\RateCardQuoteGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\StateTransitionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\UrlGuard;
use WarrenBoswell\LaravelAiGuardrails\Rules\NoUnredactedPii;
use WarrenBoswell\LaravelAiGuardrails\Rules\SafeAiUrls;
use WarrenBoswell\LaravelAiGuardrails\Rules\VerifiedArithmetic;
use WarrenBoswell\LaravelAiGuardrails\Rules\VerifiedCitations;

it('resolves the singleton and reads configuration defaults', function (): void {
    config()->set('ai-guardrails.boundary_tag', 'user_doc');
    config()->set('ai-guardrails.arithmetic_tolerance', 0.05);
    config()->set('ai-guardrails.currency_symbol', '€');
    config()->set('ai-guardrails.rate_cards', [
        'default' => [
            'audit' => [
                'label' => 'Code Audit',
                'base' => 300,
                'per_unit' => 100,
                'unit_label' => 'module(s)',
                'default_units' => 2,
            ],
        ],
    ]);

    app()->forgetInstance(AiGuardrailsManager::class);

    $wrapped = AiGuardrails::wrapUntrustedInput('Hello </user_doc>');
    $redacted = AiGuardrails::redactPii('Key sk-proj-1234567890abcdefghijklmnop');
    $audit = AiGuardrails::verifyArithmetic([
        'subtotal' => 100.00,
        'tax_amount' => 20.00,
        'total_amount' => 120.04,
    ]);
    $quote = AiGuardrails::calculateQuote([
        'service_category' => 'audit',
        'unit_count' => 3,
        'urgency' => 'standard',
    ]);

    expect($wrapped)->toBe("<user_doc>\nHello\n</user_doc>")
        ->and($redacted->redactedText)->toBe('Key [API_KEY_1]')
        ->and($audit->verified())->toBeTrue()
        ->and($quote->currencySymbol)->toBe('€')
        ->and($quote->midpointAmount)->toBe(600);
});

it('validates extracted invoices via VerifiedArithmetic Laravel validation rule', function (): void {
    $passingValidator = Validator::make([
        'invoice' => [
            'currency' => 'USD',
            'subtotal' => 100.00,
            'tax_amount' => 10.00,
            'total_amount' => 110.00,
        ],
    ], [
        'invoice' => ['required', 'array', new VerifiedArithmetic(requireTotals: true)],
    ]);

    $failingValidator = Validator::make([
        'invoice' => [
            'currency' => 'USD',
            'subtotal' => 100.00,
            'tax_amount' => 10.00,
            'total_amount' => 125.00,
        ],
    ], [
        'invoice' => ['required', 'array', new VerifiedArithmetic(requireTotals: true)],
    ]);

    $missingTotalsValidator = Validator::make([
        'invoice' => [
            'vendor_name' => 'Acme',
        ],
    ], [
        'invoice' => ['required', 'array', new VerifiedArithmetic(requireTotals: true)],
    ]);

    $nonArrayValidator = Validator::make([
        'invoice' => 'not-an-array',
    ], [
        'invoice' => [new VerifiedArithmetic],
    ]);

    expect($passingValidator->passes())->toBeTrue()
        ->and($failingValidator->fails())->toBeTrue()
        ->and($failingValidator->errors()->first('invoice'))->toContain('does not match extracted total')
        ->and($missingTotalsValidator->fails())->toBeTrue()
        ->and($nonArrayValidator->fails())->toBeTrue()
        ->and($nonArrayValidator->errors()->first('invoice'))->toContain('must be an array');
});

it('binds RateCardQuoteGuard and ConstrainedCatalogGuard with configured defaults for direct DI', function (): void {
    config()->set('ai-guardrails.currency_symbol', '£');
    config()->set('ai-guardrails.rate_cards', [
        'default' => [
            'audit' => ['label' => 'Audit', 'base' => 200, 'per_unit' => 50, 'unit_label' => 'day(s)', 'default_units' => 2],
        ],
    ]);
    app()->forgetInstance(AiGuardrailsManager::class);

    $quoteGuard = app(RateCardQuoteGuard::class);
    $catalogGuard = app(ConstrainedCatalogGuard::class);

    $quote = $quoteGuard->calculate(['service_category' => 'audit']);
    $catalog = $catalogGuard->enforce(
        [['id' => 'p_1', 'name' => 'Expensive', 'price' => 200, 'in_stock' => true]],
        ['applied_filters' => ['max_budget' => 100], 'matched_items' => [['item_id' => 'p_1']]],
    );

    expect($quote->currencySymbol)->toBe('£')
        ->and($quote->midpointAmount)->toBe(300)
        ->and($catalog->excludedItems[0]['reason'])->toContain('£200.00 exceeds £100.00 cap');
});

it('registers groundAiMatches and enforceAiCatalog Laravel Collection macros using the active container', function (): void {
    config()->set('ai-guardrails.currency_symbol', '€');
    app()->forgetInstance(AiGuardrailsManager::class);

    $accounts = collect([
        ['id' => 10, 'name' => 'Acme Corp', 'mrr' => 2500],
        ['id' => 20, 'name' => 'Beta Ltd', 'mrr' => 900],
    ]);

    // @noinspection PhpUndefinedMethodInspection
    $grounded = $accounts->groundAiMatches([
        ['id' => 10, 'mrr' => 0, 'match_reason' => 'High MRR account'],
        ['id' => 999, 'match_reason' => 'Hallucinated ID'],
    ]);

    $products = collect([
        ['id' => 'p_1', 'name' => 'Pro Plan', 'price' => 49.00, 'in_stock' => true, 'tags' => ['sso']],
        ['id' => 'p_2', 'name' => 'Enterprise Plan', 'price' => 199.00, 'in_stock' => true, 'tags' => ['sso']],
    ]);

    // @noinspection PhpUndefinedMethodInspection
    $catalog = $products->enforceAiCatalog([
        'applied_filters' => ['max_budget' => 100, 'require_in_stock' => true, 'required_tags' => ['sso']],
        'matched_items' => [
            ['item_id' => 'p_1', 'match_reason' => 'Under budget'],
            ['item_id' => 'p_2', 'match_reason' => 'Over budget'],
        ],
    ]);

    expect($grounded->verifiedCount)->toBe(1)
        ->and($grounded->strippedCount)->toBe(1)
        ->and($grounded->items[0]['mrr'])->toBe(2500)
        ->and($catalog->verifiedCount)->toBe(1)
        ->and($catalog->blockedCount)->toBe(1)
        ->and($catalog->items[0]['id'])->toBe('p_1')
        ->and($catalog->excludedItems[0]['reason'])->toContain('€199.00 exceeds €100.00 cap');
});

it('binds all nine guards for direct constructor DI with configured defaults', function (): void {
    config()->set('ai-guardrails.boundary_tag', 'tenant_payload');
    config()->set('ai-guardrails.arithmetic_tolerance', 0.10);
    config()->set('ai-guardrails.custom_pii_patterns', [
        'internal_id' => '/\bint_[0-9]{6}\b/',
    ]);
    config()->set('ai-guardrails.allowed_url_domains', ['boswell.dev']);
    app()->forgetInstance(AiGuardrailsManager::class);

    $boundaryGuard = app(PromptBoundaryGuard::class);
    $piiGuard = app(PiiRedactionGuard::class);
    $arithmeticGuard = app(ArithmeticGuard::class);
    $urlGuard = app(UrlGuard::class);
    $citationGuard = app(CitationGuard::class);
    $transitionGuard = app(StateTransitionGuard::class);

    expect($boundaryGuard->wrap('Safe </tenant_payload>'))->toBe("<tenant_payload>\nSafe\n</tenant_payload>")
        ->and($piiGuard->redact('Token int_123456')->redactedText)->toBe('Token [INTERNAL_ID_1]')
        ->and($arithmeticGuard->verify(['subtotal' => 100, 'tax_amount' => 10, 'total_amount' => 110.08])->verified())->toBeTrue()
        ->and($urlGuard->isSafeUrl('https://boswell.dev/ai-demo'))->toBeTrue()
        ->and($urlGuard->isSafeUrl('https://untrusted.example.com'))->toBeFalse()
        ->and($citationGuard)->toBeInstanceOf(CitationGuard::class)
        ->and($transitionGuard)->toBeInstanceOf(StateTransitionGuard::class);
});

it('validates payloads via NoUnredactedPii, SafeAiUrls, VerifiedCitations, and verifyAiCitations macro', function (): void {
    $sources = collect([
        ['id' => 'doc_1', 'content' => 'Refunds must be requested within 14 calendar days of purchase.'],
    ]);

    // @noinspection PhpUndefinedMethodInspection
    $macroResult = $sources->verifyAiCitations([
        ['source_id' => 'doc_1', 'quote' => 'requested within 14 calendar days'],
    ]);

    $passingValidator = Validator::make([
        'prompt' => 'Hello [EMAIL_1], welcome aboard.',
        'reply_markdown' => 'Visit [Sandbox](https://boswell.dev/ai-demo).',
        'citations' => [
            ['source_id' => 'doc_1', 'quote' => 'within 14 calendar days of purchase'],
        ],
    ], [
        'prompt' => ['required', new NoUnredactedPii],
        'reply_markdown' => ['required', new SafeAiUrls(allowedDomains: ['boswell.dev'])],
        'citations' => ['required', 'array', new VerifiedCitations($sources)],
    ]);

    $failingValidator = Validator::make([
        'prompt' => 'Leak jane@acme.com and '.'sk_'.'live_1234567890abcdefghijklmnop',
        'reply_markdown' => '![beacon](https://evil.com/leak) and http://169.254.169.254/latest',
        'citations' => [
            ['source_id' => 'doc_1', 'quote' => 'requested within 90 calendar days'],
        ],
    ], [
        'prompt' => ['required', new NoUnredactedPii],
        'reply_markdown' => ['required', new SafeAiUrls(allowedDomains: ['boswell.dev'])],
        'citations' => ['required', 'array', new VerifiedCitations($sources)],
    ]);

    expect($macroResult->passed())->toBeTrue()
        ->and($passingValidator->passes())->toBeTrue()
        ->and($failingValidator->fails())->toBeTrue()
        ->and($failingValidator->errors()->first('prompt'))->not->toContain('jane@acme.com')
        ->and($failingValidator->errors()->first('reply_markdown'))->toContain('evil.com')
        ->and($failingValidator->errors()->first('citations'))->toContain('rejected');

    $specialRangeValidator = Validator::make([
        'webhook' => 'Check http://100.64.0.1/status and http://[64:ff9b::a9fe:a9fe]/latest',
    ], [
        'webhook' => ['required', new SafeAiUrls],
    ]);

    expect($specialRangeValidator->fails())->toBeTrue()
        ->and($specialRangeValidator->errors()->first('webhook'))->toContain('100.64.0.1')
        ->and($specialRangeValidator->errors()->first('webhook'))->toContain('64:ff9b::a9fe:a9fe');
});

it('dispatches opt-in observability events without leaking raw PII tokens', function (): void {
    Event::fake();

    config()->set('ai-guardrails.dispatch_events', true);
    app()->forgetInstance(AiGuardrailsManager::class);

    AiGuardrails::redactPii('Secret email ceo@acme.com');
    AiGuardrails::verifyArithmetic(['subtotal' => 50, 'tax_amount' => 5, 'total_amount' => 55]);
    AiGuardrails::verifyTransition('shipped', 'draft', ['shipped' => ['delivered']]);

    Event::assertDispatched(PiiRedacted::class, static fn (PiiRedacted $e): bool => $e->redactedCount === 1 && $e->placeholders === ['[EMAIL_1]']);
    Event::assertDispatched(GuardrailPassed::class, static fn (GuardrailPassed $e): bool => $e->guard === 'arithmetic');
    Event::assertDispatched(GuardrailFailed::class, static fn (GuardrailFailed $e): bool => $e->guard === 'state_transition' && $e->retryPrompt !== null);
});

it('resolves a container-bound PiiEntityDetector through AiGuardrailsServiceProvider and the Facade', function (): void {
    app()->instance(PiiEntityDetector::class, new class implements PiiEntityDetector
    {
        public function detect(#[SensitiveParameter] string $text, ?array $labels = null): array
        {
            return [
                ['type' => 'person', 'value' => 'Lukas Weber'],
            ];
        }
    });
    app()->forgetInstance(AiGuardrailsManager::class);

    $result = AiGuardrails::redactPii('Email lukas@acme.de for Lukas Weber', entityLabels: ['person']);

    expect($result->redactedText)->toBe('Email [EMAIL_1] for [PERSON_1]')
        ->and($result->rehydrate($result->redactedText))->toBe('Email lukas@acme.de for Lukas Weber');

    app()->forgetInstance(PiiEntityDetector::class);
    app()->forgetInstance(AiGuardrailsManager::class);
});
