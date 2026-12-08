<?php

declare(strict_types=1);

use WarrenBoswell\LaravelAiGuardrails\AiGuardrails;
use WarrenBoswell\LaravelAiGuardrails\Guards\CitationGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\StateTransitionGuard;
use WarrenBoswell\LaravelAiGuardrails\Guards\UrlGuard;
use WarrenBoswell\LaravelAiGuardrails\Tests\Fixtures\DemoOrderStatus;

describe('UrlGuard', function (): void {
    it('blocks Markdown image exfiltration beacons, dangerous schemes, SSRF targets, and unapproved domains', function (): void {
        $guard = new UrlGuard(defaultAllowedDomains: ['boswell.dev', 'laravel.com']);

        $markdown = implode("\n", [
            'Read the [Official Guide](https://docs.laravel.com/13.x/ai) and https://boswell.dev/ai-demo.',
            'Exfiltration pixel: ![beacon](https://boswell.dev/track?leak=secret)',
            'XSS attempt: [Click here](javascript:alert(1))',
            'Metadata SSRF: https://169.254.169.254/latest/meta-data/',
            'Untrusted domain: [Phish](https://evil.example.org/login)',
        ]);

        $result = $guard->audit($markdown);

        expect($result->passed())->toBeFalse()
            ->and($result->blockedCount)->toBe(4)
            ->and($result->validUrls)->toBe([
                'https://docs.laravel.com/13.x/ai',
                'https://boswell.dev/ai-demo',
            ])
            ->and($result->sanitizedText)->toContain('[Official Guide](https://docs.laravel.com/13.x/ai)')
            ->and($result->sanitizedText)->toContain('[IMAGE_REMOVED]')
            ->and($result->sanitizedText)->toContain('Click here [LINK_REMOVED]')
            ->and($result->sanitizedText)->toContain('[URL_REMOVED]')
            ->and($result->toRetryPrompt())->toContain('169.254.169.254');
    });

    it('enforces contextual URL grounding against hallucinated paths and blocks IPv4/IPv6 SSRF tricks in isSafeUrl', function (): void {
        $guard = new UrlGuard;

        $sourceContext = 'Reference docs: https://acme.com/pricing and https://acme.com/security.';
        $aiOutput = 'See [Pricing](https://acme.com/pricing) and [Invented](https://acme.com/secret-discount).';

        $grounded = $guard->audit($aiOutput, groundedContext: $sourceContext);

        expect($grounded->blockedCount)->toBe(1)
            ->and($grounded->validUrls)->toBe(['https://acme.com/pricing'])
            ->and($grounded->blockedUrls[0]['reason'])->toContain('Hallucinated URL')
            ->and($guard->isSafeUrl('https://boswell.dev/ai-demo'))->toBeTrue()
            ->and($guard->isSafeUrl('http://boswell.dev/ai-demo', requireHttps: true))->toBeFalse()
            ->and($guard->isSafeUrl('http://127.0.0.1:8080/admin'))->toBeFalse()
            ->and($guard->isSafeUrl('http://10.0.0.42/internal'))->toBeFalse()
            ->and($guard->isSafeUrl('http://[::1]/local'))->toBeFalse()
            ->and($guard->isSafeUrl('http://[::ffff:169.254.169.254]/latest'))->toBeFalse()
            ->and($guard->isSafeUrl('http://2130706433/decimal-loopback'))->toBeFalse()
            ->and($guard->isSafeUrl('http://127.00.0.1/octal-loopback'))->toBeFalse()
            ->and($guard->isSafeUrl('http://0x7f.0.0.1/hex-loopback'))->toBeFalse()
            ->and($guard->isSafeUrl('http://127.1/shorthand-loopback'))->toBeFalse()
            ->and($guard->isSafeUrl('http://metadata.google.internal/computeMetadata/v1/'))->toBeFalse()
            ->and($guard->isSafeUrl('https://boswell.dev@evil.com/spoof', allowedDomains: ['boswell.dev']))->toBeFalse();
    });

    it('blocks whitespace-obfuscated Markdown schemes, unquoted/spaced HTML attributes, and handles case-insensitive grounded hosts', function (): void {
        $guard = new UrlGuard(defaultAllowedDomains: ['boswell.dev']);

        $tricky = implode("\n", [
            "Obfuscated MD: [Click](java\tscript:alert(1)) and [Spaced](javascript: alert(2))",
            'Angle bracket safe: [Sandbox](<https://Boswell.dev/ai-demo>)',
            'Unquoted HTML img: <img src=https://boswell.dev/track.png>',
            'Spaced HTML attr: <a href = "javascript:alert(3)">Bad</a>',
        ]);

        $result = $guard->audit($tricky, groundedContext: 'Visit https://boswell.dev/ai-demo');

        expect($result->blockedCount)->toBe(4)
            ->and($result->validUrls)->toBe(['https://Boswell.dev/ai-demo'])
            ->and($result->sanitizedText)->not->toContain('javascript:')
            ->and($result->sanitizedText)->not->toContain('track.png')
            ->and($result->sanitizedText)->toContain('href="#blocked"')
            ->and($result->sanitizedText)->toContain('[Sandbox](<https://Boswell.dev/ai-demo>)');
    });
});

describe('CitationGuard', function (): void {
    it('verifies verbatim substrings with smart-quote and whitespace normalization and strips fabricated citations', function (): void {
        $guard = new CitationGuard;

        $sources = [
            'msa_2026' => "Section 4.2 — Payment Terms:\nAll enterprise invoices are payable within “Net 30” calendar days of issue.",
            'sla_2026' => 'Platform uptime commitment is 99.95% measured monthly.',
        ];

        $result = $guard->verify($sources, [
            [
                'source_id' => 'msa_2026',
                'quote' => '...payable within "Net 30" calendar days...',
                'claim' => '30-day payment terms',
            ],
            [
                'source_id' => 'msa_2026',
                'quote' => 'payable within Net 90 calendar days', // Fabricated figure!
                'claim' => 'Hallucinated 90-day terms',
            ],
            [
                'source_id' => 'missing_doc',
                'quote' => 'Platform uptime commitment is 99.95%',
            ],
            [
                'source_id' => 'sla_2026',
                'quote' => 'uptime', // Too short (< 8 chars)
            ],
            'malformed-raw-string-entry',
        ]);

        $outerEllipsis = $guard->verify($sources, [
            [
                'source_id' => 'sla_2026',
                'quote' => '..."Platform uptime commitment is 99.95%"...',
            ],
        ]);

        expect($result)->toHaveCount(1)
            ->and($result->passed())->toBeFalse()
            ->and($result->verifiedCount)->toBe(1)
            ->and($result->rejectedCount)->toBe(4)
            ->and($result->verifiedCitations[0]['claim'])->toBe('30-day payment terms')
            ->and($result->toRetryPrompt())->toContain('Net 90')
            ->and($result->toRetryPrompt())->toContain('missing_doc')
            ->and($outerEllipsis->passed())->toBeTrue();
    });
});

describe('StateTransitionGuard', function (): void {
    it('enforces state machine transitions with PHP BackedEnums and numeric/enum action ceilings', function (): void {
        $guard = new StateTransitionGuard;

        $transitions = [
            'pending' => [DemoOrderStatus::Paid],
            'paid' => [DemoOrderStatus::Shipped, DemoOrderStatus::Refunded],
            'shipped' => [],
        ];

        $validRefund = $guard->verify(
            currentState: DemoOrderStatus::Paid,
            proposedState: DemoOrderStatus::Refunded,
            allowedTransitions: $transitions,
            parameters: ['refund_amount' => '$85.00', 'reason_code' => 'duplicate'],
            parameterBounds: [
                'refund_amount' => ['required' => true, 'min' => 0.01, 'max' => 120.00],
                'reason_code' => ['allowed' => ['duplicate', 'damaged']],
            ],
        );

        $illegalTransition = $guard->verify(
            currentState: DemoOrderStatus::Shipped,
            proposedState: DemoOrderStatus::Draft,
            allowedTransitions: $transitions,
            parameters: ['refund_amount' => 250.00],
            parameterBounds: [
                'refund_amount' => ['max' => 120.00],
            ],
        );

        expect($validRefund->passed())->toBeTrue()
            ->and($validRefund->denied())->toBeFalse()
            ->and($validRefund->toRetryPrompt())->toBeNull()
            ->and($illegalTransition->passed())->toBeFalse()
            ->and($illegalTransition->denied())->toBeTrue()
            ->and($illegalTransition->violations)->toHaveCount(2)
            ->and($illegalTransition->toRetryPrompt())->toContain('Transition from "shipped" to "draft" is not permitted')
            ->and($illegalTransition->toRetryPrompt())->toContain('exceeds maximum ceiling 120');

        $boolAndPrecision = $guard->verify(
            currentState: 'paid',
            proposedState: 'refunded',
            allowedTransitions: ['paid' => ['refunded']],
            parameters: ['notify' => ['not-a-bool'], 'fee_rate' => 0.009],
            parameterBounds: [
                'notify' => ['allowed' => [false, true]],
                'fee_rate' => ['min' => 0.01],
            ],
        );

        expect($boolAndPrecision->denied())->toBeTrue()
            ->and($boolAndPrecision->violations)->toHaveCount(2)
            ->and($boolAndPrecision->detail)->toContain('0.009')
            ->and($boolAndPrecision->detail)->toContain('must be a scalar or enum');

        $numericKeys = $guard->verify(
            currentState: '1',
            proposedState: '2',
            allowedTransitions: ['1' => ['2']],
        );

        expect($numericKeys->passed())->toBeTrue();
    });
});

describe('AiGuardrails::retry() self-correction runner', function (): void {
    it('feeds deterministic retry prompts back into the attempt callback until verification passes', function (): void {
        $manager = new AiGuardrails;
        $seenPrompts = [];

        $outcome = $manager->retry(
            attempt: function (?string $retryPrompt, int $attempt) use (&$seenPrompts): array {
                $seenPrompts[] = $retryPrompt;

                if ($attempt === 1) {
                    return [
                        'currency' => 'USD',
                        'subtotal' => 100.00,
                        'tax_amount' => 15.00,
                        'total_amount' => 199.00, // Drift on attempt 1
                    ];
                }

                return [
                    'currency' => 'USD',
                    'subtotal' => 100.00,
                    'tax_amount' => 15.00,
                    'total_amount' => 115.00, // Corrected on attempt 2
                ];
            },
            verify: fn (array $payload) => $manager->verifyArithmetic($payload),
            maxAttempts: 3,
            additionalRetryInstructions: 'Return JSON only.',
        );

        expect($outcome->passed())->toBeTrue()
            ->and($outcome->retried())->toBeTrue()
            ->and($outcome->attempts)->toBe(2)
            ->and($seenPrompts[0])->toBeNull()
            ->and($seenPrompts[1])->toContain('Arithmetic verification failed')
            ->and($seenPrompts[1])->toContain('Return JSON only.')
            ->and($outcome->payload['total_amount'])->toBe(115.00);
    });
});
