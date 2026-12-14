<?php

declare(strict_types=1);

use WarrenBoswell\LaravelAiGuardrails\Contracts\PiiEntityDetector;
use WarrenBoswell\LaravelAiGuardrails\Guards\PiiRedactionGuard;
use WarrenBoswell\LaravelAiGuardrails\Support\RemotePiiDetector;
use WarrenBoswell\LaravelAiGuardrails\Support\RemoteRedactionClient;

describe('PiiRedactionGuard EU checksummed IDs & shared conformance', function (): void {
    it('passes every shared JSON conformance fixture cleanly', function (): void {
        $raw = file_get_contents(__DIR__.'/../Fixtures/pii-conformance.json');
        expect($raw)->toBeString();

        /** @var array{cases: list<array{name: string, types: list<string>, input: string, expected_redacted: string, expected_count: int, expected_types: list<string>, expected_token_map: array<string, string>}>} $suite */
        $suite = json_decode((string) $raw, true, 512, JSON_THROW_ON_ERROR);
        $guard = new PiiRedactionGuard;

        foreach ($suite['cases'] as $case) {
            $result = $guard->redact($case['input'], $case['types']);

            expect($result->redactedText)->toBe($case['expected_redacted'], "Failed case [{$case['name']}] redactedText")
                ->and($result->redactedCount)->toBe($case['expected_count'], "Failed case [{$case['name']}] redactedCount")
                ->and($result->detectedTypes)->toBe($case['expected_types'], "Failed case [{$case['name']}] detectedTypes")
                ->and($result->tokenMap)->toBe($case['expected_token_map'], "Failed case [{$case['name']}] tokenMap")
                ->and($result->rehydrate($result->redactedText))->toBe($case['input'], "Failed case [{$case['name']}] round-trip rehydrate");
        }
    });

    it('validates German Steuer-ID (ISO 7064 Mod 11,10), German SVNR (weighted Mod-10), and French NIR (Mod-97 + Corsica 2A/2B)', function (): void {
        $guard = new PiiRedactionGuard;

        expect($guard->passesGermanSteuerId('86095742719'))->toBeTrue()
            ->and($guard->passesGermanSteuerId('86 095 742 719'))->toBeTrue()
            ->and($guard->passesGermanSteuerId('42736281526'))->toBeTrue() // 3 non-consecutive 2s
            ->and($guard->passesGermanSteuerId('86095742718'))->toBeFalse() // wrong check digit
            ->and($guard->passesGermanSteuerId('06095742719'))->toBeFalse() // leading zero
            ->and($guard->passesGermanSteuerId('11123456789'))->toBeFalse() // 3 consecutive identical digits
            ->and($guard->passesGermanSvnr('15 070649 C 103'))->toBeTrue()
            ->and($guard->passesGermanSvnr('65170839J003'))->toBeTrue()
            ->and($guard->passesGermanSvnr('15 070649 C 104'))->toBeFalse() // wrong check digit
            ->and($guard->passesGermanSvnr('00 070649 C 103'))->toBeFalse() // zero area code
            ->and($guard->passesGermanSvnr('15 350649 C 103'))->toBeFalse() // invalid day 35
            ->and($guard->passesFrenchNir('1 85 05 78 006 084 91'))->toBeTrue()
            ->and($guard->passesFrenchNir('185057800608491'))->toBeTrue()
            ->and($guard->passesFrenchNir('2 90 11 2A 004 012 65'))->toBeTrue()
            ->and($guard->passesFrenchNir('1 76 04 2B 033 105 44'))->toBeTrue()
            ->and($guard->passesFrenchNir('1 85 05 78 006 084 90'))->toBeFalse() // wrong mod-97 key
            ->and($guard->passesFrenchNir('1 85 15 78 006 084 91'))->toBeFalse(); // invalid month 15
    });

    it('prioritizes French NIR over Luhn credit_card when ALL_TYPES is enabled', function (): void {
        $guard = new PiiRedactionGuard(defaultTypes: PiiRedactionGuard::ALL_TYPES);

        // 1 85 05 78 006 084 91 is a valid 15-digit French NIR.
        $result = $guard->redact('Dossier 185057800608491');

        expect($result->redactedText)->toBe('Dossier [FR_NIR_1]')
            ->and($result->detectedTypes)->toBe(['fr_nir']);
    });
});

describe('PiiEntityDetector & RemotePiiDetector hybrid redaction', function (): void {
    it('merges UTF-8 German and French entity spans while protecting Pass-1 placeholders and deduplicating repeated values', function (): void {
        $fakeDetector = new class implements PiiEntityDetector
        {
            public ?string $receivedText = null;

            /** @var list<string>|null */
            public ?array $receivedLabels = null;

            public function detect(#[SensitiveParameter] string $text, ?array $labels = null): array
            {
                $this->receivedText = $text;
                $this->receivedLabels = $labels;

                $name1 = 'François Müller';
                $addr = 'Bahnhofstraße 14a, 80335 München';
                $firstNamePos = mb_strpos($text, $name1, 0, 'UTF-8');
                $secondNamePos = mb_strpos($text, $name1, ($firstNamePos ?: 0) + 1, 'UTF-8');
                $addrPos = mb_strpos($text, $addr, 0, 'UTF-8');
                $emailPlaceholderPos = mb_strpos($text, '[EMAIL_1]', 0, 'UTF-8');

                return [
                    // Overlapping existing placeholder must be safely ignored.
                    [
                        'type' => 'person',
                        'value' => '[EMAIL_1]',
                        'start' => $emailPlaceholderPos !== false ? $emailPlaceholderPos : 0,
                        'end' => ($emailPlaceholderPos !== false ? $emailPlaceholderPos : 0) + 9,
                        'score' => 0.99,
                    ],
                    [
                        'type' => 'person',
                        'value' => $name1,
                        'start' => $firstNamePos !== false ? $firstNamePos : 0,
                        'end' => ($firstNamePos !== false ? $firstNamePos : 0) + mb_strlen($name1, 'UTF-8'),
                        'score' => 0.92,
                    ],
                    [
                        'type' => 'street address',
                        'value' => $addr,
                        'start' => $addrPos !== false ? $addrPos : 0,
                        'end' => ($addrPos !== false ? $addrPos : 0) + mb_strlen($addr, 'UTF-8'),
                        'score' => 0.88,
                    ],
                    [
                        'type' => 'person',
                        'value' => $name1,
                        'start' => $secondNamePos !== false ? $secondNamePos : 0,
                        'end' => ($secondNamePos !== false ? $secondNamePos : 0) + mb_strlen($name1, 'UTF-8'),
                        'score' => 0.91,
                    ],
                ];
            }
        };

        $guard = new PiiRedactionGuard(
            defaultTypes: PiiRedactionGuard::ALL_TYPES,
            entityDetector: $fakeDetector,
            defaultEntityLabels: ['person', 'street address'],
        );

        $input = 'Kunde François Müller wohnt in Bahnhofstraße 14a, 80335 München. E-Mail: francois@beispiel.de, Steuer-ID 86095742719. Rückruf an François Müller.';
        $result = $guard->redact($input);

        // Pass 1 must scrub raw email and Steuer-ID BEFORE calling the external NER detector.
        expect($fakeDetector->receivedText)->not->toContain('francois@beispiel.de')
            ->and($fakeDetector->receivedText)->not->toContain('86095742719')
            ->and($fakeDetector->receivedLabels)->toBe(['person', 'street address'])
            ->and($result->redactedText)->toBe('Kunde [PERSON_1] wohnt in [STREET_ADDRESS_1]. E-Mail: [EMAIL_1], Steuer-ID [DE_STEUER_ID_1]. Rückruf an [PERSON_1].')
            ->and($result->redactedCount)->toBe(5)
            ->and($result->detectedTypes)->toBe(['de_steuer_id', 'email', 'person', 'street_address'])
            ->and($result->rehydrate($result->redactedText))->toBe($input)
            ->and($result->rehydrateArray(['greeting' => 'Bonjour [PERSON_1]', 'skip' => '[PERSON_1]'], exceptKeys: ['skip']))
            ->toBe(['greeting' => 'Bonjour François Müller', 'skip' => '[PERSON_1]']);
    });

    it('supports substring fallback when a custom PiiEntityDetector omits start/end offsets', function (): void {
        $simpleDetector = new class implements PiiEntityDetector
        {
            public function detect(#[SensitiveParameter] string $text, ?array $labels = null): array
            {
                return [
                    ['type' => 'person', 'value' => 'Chloé Lefèvre'],
                    ['type' => 'city', 'value' => 'Lyon'],
                ];
            }
        };

        $guard = new PiiRedactionGuard(entityDetector: $simpleDetector);
        $result = $guard->redact('Chloé Lefèvre habite à Lyon. Merci Chloé Lefèvre.');

        expect($result->redactedText)->toBe('[PERSON_1] habite à [CITY_1]. Merci [PERSON_1].')
            ->and($result->rehydrate($result->redactedText))->toBe('Chloé Lefèvre habite à Lyon. Merci Chloé Lefèvre.');
    });

    it('calls RemotePiiDetector with Bearer auth, parses entities, handles fail_open vs fail_closed, and masks apiKey in __debugInfo', function (): void {
        $capturedRequest = [];

        $okDetector = new RemotePiiDetector(
            baseUrl: 'http://pii-shield:8080/',
            apiKey: 'secret-bearer-token',
            threshold: 0.4,
            timeoutSeconds: 2.5,
            failMode: RemotePiiDetector::FAIL_CLOSED,
            transport: static function (string $url, array $headers, string $body, float $timeout) use (&$capturedRequest): array {
                $capturedRequest = compact('url', 'headers', 'body', 'timeout');

                return [
                    'status' => 200,
                    'body' => json_encode([
                        'entities' => [
                            ['label' => 'person', 'text' => 'Sarah Jenkins', 'start' => 6, 'end' => 19, 'score' => 0.94],
                        ],
                    ], JSON_THROW_ON_ERROR),
                ];
            },
        );

        $entities = $okDetector->detect('Hello Sarah Jenkins', ['person', 'street_address']);

        expect($capturedRequest['url'])->toBe('http://pii-shield:8080/v1/detect')
            ->and($capturedRequest['headers']['Authorization'])->toBe('Bearer secret-bearer-token')
            ->and($capturedRequest['timeout'])->toBe(2.5)
            ->and($entities)->toBe([
                ['type' => 'person', 'value' => 'Sarah Jenkins', 'start' => 6, 'end' => 19, 'score' => 0.94],
            ])
            ->and(print_r($okDetector, true))->not->toContain('secret-bearer-token');

        // Default fail_mode MUST fail closed under GDPR so unreachable NER never silently leaks names/addresses.
        $defaultFailClosedDetector = new RemotePiiDetector(
            baseUrl: 'http://pii-shield:8080',
            transport: static fn (): array => ['status' => 503, 'body' => 'Service Unavailable'],
        );

        $failOpenDetector = new RemotePiiDetector(
            baseUrl: 'http://pii-shield:8080',
            failMode: RemotePiiDetector::FAIL_OPEN,
            transport: static fn (): array => ['status' => 503, 'body' => 'Service Unavailable'],
        );

        expect($failOpenDetector->detect('Hello Sarah Jenkins'))->toBe([])
            ->and(fn () => $defaultFailClosedDetector->detect('Hello Sarah Jenkins'))
            ->toThrow(RuntimeException::class, 'HTTP 503');
    });

    it('aligns Unicode codepoint spans across dense 2/3/4-byte UTF-8 emojis, ZWJ sequences, and accented DE/FR names without slicing', function (): void {
        $text = '😀 👨‍👩‍👧‍👦 €50 — Kunde François Müller, Bahnhofstraße 14a, 80335 München 🎉 Chloé Lefèvre!';

        // Compute exact Unicode scalar codepoint offsets matching Rust `text[..byte].chars().count()`.
        $entities = [];

        foreach (['François Müller' => 'person', 'Bahnhofstraße 14a, 80335 München' => 'address', 'Chloé Lefèvre' => 'person'] as $needle => $type) {
            $start = mb_strpos($text, $needle, 0, 'UTF-8');
            $end = $start + mb_strlen($needle, 'UTF-8');
            $entities[] = ['type' => $type, 'value' => $needle, 'start' => $start, 'end' => $end, 'score' => 0.95];
        }

        $detector = new class($entities) implements PiiEntityDetector
        {
            /** @param list<array{type: string, value: string, start: int, end: int, score: float}> $entities */
            public function __construct(private readonly array $entities) {}

            public function detect(#[SensitiveParameter] string $text, ?array $labels = null): array
            {
                return $this->entities;
            }
        };

        $guard = new PiiRedactionGuard(entityDetector: $detector);
        $result = $guard->redact($text);

        expect($result->redactedText)->toBe('😀 👨‍👩‍👧‍👦 €50 — Kunde [PERSON_1], [ADDRESS_1] 🎉 [PERSON_2]!')
            ->and($result->rehydrate($result->redactedText))->toBe($text);
    });

    it('supports RemoteRedactionClient full-context sealed mode with X-Tenant-Id and fail-closed error handling', function (): void {
        $captured = [];

        $client = new RemoteRedactionClient(
            baseUrl: 'http://127.0.0.1:8080',
            apiKey: 'secret-bearer-token-1234',
            transport: static function (string $url, array $headers, string $body) use (&$captured): array {
                $captured[] = compact('url', 'headers', 'body');

                if (str_ends_with($url, '/v1/redact')) {
                    return [
                        'status' => 200,
                        'body' => json_encode([
                            'redacted_text' => 'Hi [PERSON_1], card [CREDIT_CARD_1]',
                            'sealed_token_map' => 'agp_map_ciphertext_blob',
                            'one_way_placeholders' => ['[CREDIT_CARD_1]'],
                        ], JSON_THROW_ON_ERROR),
                    ];
                }

                return [
                    'status' => 200,
                    'body' => json_encode([
                        'text' => 'Hi Sarah Jenkins, card [CREDIT_CARD_1]',
                    ], JSON_THROW_ON_ERROR),
                ];
            },
        );

        $redacted = $client->redact('Hi Sarah Jenkins, card 4532 0151 1283 0366', mode: 'sealed', tenantId: 'tenant_acme');
        $rehydrated = $client->rehydrate(
            text: (string) $redacted['redacted_text'],
            sealedTokenMap: (string) $redacted['sealed_token_map'],
            tenantId: 'tenant_acme',
        );

        expect($captured[0]['url'])->toBe('http://127.0.0.1:8080/v1/redact')
            ->and($captured[0]['headers']['X-Tenant-Id'])->toBe('tenant_acme')
            ->and($captured[1]['url'])->toBe('http://127.0.0.1:8080/v1/rehydrate')
            ->and($captured[1]['headers']['X-Tenant-Id'])->toBe('tenant_acme')
            ->and($rehydrated)->toBe('Hi Sarah Jenkins, card [CREDIT_CARD_1]')
            ->and(print_r($client, true))->not->toContain('secret-bearer-token-1234');
    });

    it('supports RemoteRedactionClient::redactData() and rehydrateData() for structured multi-field ticket threads', function (): void {
        $capturedBodies = [];

        $client = new RemoteRedactionClient(
            baseUrl: 'http://127.0.0.1:8080',
            apiKey: 'secret-bearer-token-1234',
            transport: static function (string $url, array $headers, string $body) use (&$capturedBodies): array {
                $decoded = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
                $capturedBodies[] = $decoded;

                if (str_ends_with($url, '/v1/redact')) {
                    return [
                        'status' => 200,
                        'body' => json_encode([
                            'redacted_data' => [
                                'ticket_id' => 'TKT-42',
                                'subject' => 'Refund for [PERSON_1]',
                                'comments' => ['[PERSON_1] confirmed [EMAIL_1]'],
                            ],
                            'sealed_token_map' => 'agp_map_v2_k1.blob',
                        ], JSON_THROW_ON_ERROR),
                    ];
                }

                return [
                    'status' => 200,
                    'body' => json_encode([
                        'data' => [
                            'ticket_id' => 'TKT-42',
                            'subject' => 'Refund for Sarah Jenkins',
                            'comments' => ['Sarah Jenkins confirmed sarah@acme.co.uk'],
                        ],
                    ], JSON_THROW_ON_ERROR),
                ];
            },
        );

        $redacted = $client->redactData(
            data: [
                'ticket_id' => 'TKT-42',
                'subject' => 'Refund for Sarah Jenkins',
                'comments' => ['Sarah Jenkins confirmed sarah@acme.co.uk'],
            ],
            mode: 'sealed',
            tenantId: 'tenant_acme',
            exceptKeys: ['ticket_id'],
            options: ['allowlist' => ['Acme Cloud']],
        );

        $rehydrated = $client->rehydrateData(
            data: $redacted['redacted_data'],
            sealedTokenMap: (string) $redacted['sealed_token_map'],
            tenantId: 'tenant_acme',
            exceptKeys: ['ticket_id'],
        );

        expect($capturedBodies[0]['except_keys'])->toBe(['ticket_id'])
            ->and($capturedBodies[0]['allowlist'])->toBe(['Acme Cloud'])
            ->and($capturedBodies[1]['sealed_token_map'])->toBe('agp_map_v2_k1.blob')
            ->and($rehydrated['subject'])->toBe('Refund for Sarah Jenkins')
            ->and($rehydrated['comments'][0])->toBe('Sarah Jenkins confirmed sarah@acme.co.uk');
    });
});
