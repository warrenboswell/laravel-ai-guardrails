<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use InvalidArgumentException;
use SensitiveParameter;
use WarrenBoswell\LaravelAiGuardrails\Results\PiiRedactionResult;

/** @noinspection PhpClassCanBeReadonlyInspection */
class PiiRedactionGuard
{
    /**
     * Default redaction detector types in evaluation order.
     *
     * @var list<string>
     */
    public const DEFAULT_TYPES = [
        'api_key',
        'credit_card',
        'email',
        'ipv4',
        'phone',
    ];

    /**
     * Extended built-in redaction detector types including IBAN (mod-97), US SSN, and UK National Insurance.
     *
     * @var list<string>
     */
    public const ALL_TYPES = [
        'api_key',
        'credit_card',
        'iban',
        'ssn',
        'uk_ni',
        'email',
        'ipv4',
        'phone',
    ];

    /**
     * @param  list<string>  $defaultTypes
     * @param  array<string, string>  $customPatterns  Map of detector type name (e.g. 'customer_token') => PCRE regex
     */
    public function __construct(
        private readonly array $defaultTypes = self::DEFAULT_TYPES,
        private readonly array $customPatterns = [],
    ) {}

    /**
     * Redact PII and secret tokens into reversible numbered placeholders before calling an external LLM.
     *
     * @param  list<string>|null  $types
     */
    public function redact(#[SensitiveParameter] string $input, ?array $types = null): PiiRedactionResult
    {
        $configuredDefaults = $this->defaultTypes !== [] ? $this->defaultTypes : self::DEFAULT_TYPES;
        $baseTypes = ($types !== null && $types !== [])
            ? array_values(array_unique($types))
            : array_values(array_unique([...$configuredDefaults, ...array_keys($this->customPatterns)]));

        $text = $input;
        $tokenMap = [];
        $valueToPlaceholder = [];
        $prefixCounters = $this->seedExistingPlaceholderCounters($input);
        $detectedTypes = [];
        $redactedCount = 0;

        $assignPlaceholder = static function (string $type, string $placeholderPrefix, string $rawValue) use (
            &$tokenMap,
            &$valueToPlaceholder,
            &$prefixCounters,
            &$detectedTypes,
            &$redactedCount,
        ): string {
            $redactedCount++;
            $detectedTypes[$type] = true;

            if (isset($valueToPlaceholder[$rawValue])) {
                return $valueToPlaceholder[$rawValue];
            }

            $prefixCounters[$placeholderPrefix] = ($prefixCounters[$placeholderPrefix] ?? 0) + 1;
            $placeholder = sprintf('[%s_%d]', $placeholderPrefix, $prefixCounters[$placeholderPrefix]);
            $valueToPlaceholder[$rawValue] = $placeholder;
            $tokenMap[$placeholder] = $rawValue;

            return $placeholder;
        };

        // Evaluate custom regex detectors first if active so domain-specific tokens take precedence.
        foreach ($this->customPatterns as $customType => $pattern) {
            if ($pattern === '' || ! in_array($customType, $baseTypes, true)) {
                continue;
            }

            if (! $this->isValidRegex($pattern)) {
                throw new InvalidArgumentException("Invalid PCRE pattern configured for custom PII detector [$customType].");
            }

            $prefix = strtoupper((string) preg_replace('/[^a-zA-Z0-9]+/', '_', $customType));
            $prefix = trim($prefix, '_') !== '' ? trim($prefix, '_') : 'CUSTOM';

            $text = preg_replace_callback(
                $pattern,
                static fn (array $matches): string => $matches[0] === ''
                    ? ''
                    : $assignPlaceholder($customType, $prefix, $matches[0]),
                $text,
            ) ?? $text;
        }

        if (in_array('api_key', $baseTypes, true)) {
            $pemPattern = '/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/';
            $text = preg_replace_callback(
                $pemPattern,
                static fn (array $matches): string => $assignPlaceholder('api_key', 'API_KEY', $matches[0]),
                $text,
            ) ?? $text;

            $apiKeyPattern = '/(?<![A-Za-z0-9_-])(?:'
                .'(?:sk|rk|pk)[-_](?:proj[-_]|svcacct[-_]|ant[-_](?:api\d+[-_])?|live[-_]|test[-_])?[a-zA-Z0-9_-]{16,}'
                .'|whsec_[a-zA-Z0-9_-]{16,}'
                .'|(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{20,}'
                .'|github_pat_[a-zA-Z0-9_]{22,}'
                .'|glpat-[a-zA-Z0-9_-]{20,}'
                .'|hf_[a-zA-Z0-9]{24,}'
                .'|AIza[0-9A-Za-z_-]{35}'
                .'|xox[baprs]-[0-9A-Za-z-]{16,}'
                .'|(?:AKIA|ASIA)[0-9A-Z]{16}'
                .'|SG\.[a-zA-Z0-9_-]{16,}\.[a-zA-Z0-9_-]{16,}'
                .'|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
                .')(?![A-Za-z0-9_-])/';

            $text = preg_replace_callback(
                $apiKeyPattern,
                static fn (array $matches): string => $assignPlaceholder('api_key', 'API_KEY', $matches[0]),
                $text,
            ) ?? $text;
        }

        if (in_array('credit_card', $baseTypes, true)) {
            $cardPattern = '/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/';
            $text = preg_replace_callback(
                $cardPattern,
                function (array $matches) use ($assignPlaceholder): string {
                    $candidate = $matches[0];
                    $digits = preg_replace('/\D/', '', $candidate) ?? '';

                    if (! $this->passesLuhn($digits)) {
                        return $candidate;
                    }

                    return $assignPlaceholder('credit_card', 'CREDIT_CARD', $candidate);
                },
                $text,
            ) ?? $text;
        }

        if (in_array('iban', $baseTypes, true)) {
            $ibanPattern = '/\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/i';
            $text = preg_replace_callback(
                $ibanPattern,
                function (array $matches) use ($assignPlaceholder): string {
                    $candidate = $matches[0];

                    if (! $this->passesIbanMod97($candidate)) {
                        return $candidate;
                    }

                    return $assignPlaceholder('iban', 'IBAN', $candidate);
                },
                $text,
            ) ?? $text;
        }

        if (in_array('ssn', $baseTypes, true)) {
            $ssnPattern = '/\b(?!000|666|9\d\d)\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}\b/';
            $text = preg_replace_callback(
                $ssnPattern,
                static fn (array $matches): string => $assignPlaceholder('ssn', 'SSN', $matches[0]),
                $text,
            ) ?? $text;
        }

        if (in_array('uk_ni', $baseTypes, true)) {
            $ukNiPattern = '/\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/i';
            $text = preg_replace_callback(
                $ukNiPattern,
                static fn (array $matches): string => $assignPlaceholder('uk_ni', 'UK_NI', $matches[0]),
                $text,
            ) ?? $text;
        }

        if (in_array('email', $baseTypes, true)) {
            $emailPattern = '/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/';
            $text = preg_replace_callback(
                $emailPattern,
                static fn (array $matches): string => $assignPlaceholder('email', 'EMAIL', $matches[0]),
                $text,
            ) ?? $text;
        }

        if (in_array('ipv4', $baseTypes, true)) {
            $ipv4Pattern = '/(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)/';
            $text = preg_replace_callback(
                $ipv4Pattern,
                static fn (array $matches): string => $assignPlaceholder('ipv4', 'IPV4', $matches[0]),
                $text,
            ) ?? $text;
        }

        if (in_array('phone', $baseTypes, true)) {
            $phonePattern = '/(?<![\d.])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,5}\)[\s.-]?)?(?:\d[\s.-]?){7,13}\d\b|(?:\(\d{2,5}\)[\s.-]?|\b\d{3,5}[\s.-])\d{3,4}[\s.-]\d{3,4}\b)/';
            $text = preg_replace_callback(
                $phonePattern,
                static function (array $matches) use ($assignPlaceholder): string {
                    $candidate = $matches[0];
                    $digits = preg_replace('/\D/', '', $candidate) ?? '';
                    $digitCount = strlen($digits);

                    if ($digitCount < 10 || $digitCount > 15) {
                        return $candidate;
                    }

                    return $assignPlaceholder('phone', 'PHONE', $candidate);
                },
                $text,
            ) ?? $text;
        }

        $detectedList = array_keys($detectedTypes);
        $headline = $redactedCount > 0
            ? "PHP PII Guard Redacted $redactedCount Sensitive Token(s)"
            : 'PHP PII Guard Passed Cleanly';
        $detail = $redactedCount > 0
            ? sprintf(
                'Redacted %d sensitive occurrence(s) across [%s] into %d reversible placeholder(s).',
                $redactedCount,
                implode(', ', $detectedList),
                count($tokenMap),
            )
            : 'No API keys, Luhn-valid payment cards, emails, IPv4 addresses, or phone numbers detected.';

        return new PiiRedactionResult(
            redactedText: $text,
            redactedCount: $redactedCount,
            tokenMap: $tokenMap,
            detectedTypes: $detectedList,
            headline: $headline,
            detail: $detail,
        );
    }

    /**
     * Verify whether a 13-to-19 digit string satisfies the Luhn payment card checksum.
     */
    public function passesLuhn(string $digits): bool
    {
        $length = strlen($digits);

        if ($length < 13 || $length > 19 || ! ctype_digit($digits)) {
            return false;
        }

        if (trim($digits, '0') === '') {
            return false;
        }

        $sum = 0;
        $shouldDouble = false;

        for ($i = $length - 1; $i >= 0; $i--) {
            $digit = (int) $digits[$i];

            if ($shouldDouble) {
                $digit *= 2;

                if ($digit > 9) {
                    $digit -= 9;
                }
            }

            $sum += $digit;
            $shouldDouble = ! $shouldDouble;
        }

        return $sum % 10 === 0;
    }

    /**
     * Verify whether an alphanumeric candidate satisfies ISO-13616 IBAN length and mod-97 checksum rules.
     */
    public function passesIbanMod97(string $iban): bool
    {
        $compact = strtoupper(str_replace([' ', '-'], '', $iban));
        $length = strlen($compact);

        if ($length < 15 || $length > 34 || preg_match('/^[A-Z]{2}\d{2}[A-Z0-9]+$/', $compact) !== 1) {
            return false;
        }

        $rearranged = substr($compact, 4).substr($compact, 0, 4);
        $remainder = 0;

        for ($i = 0; $i < $length; $i++) {
            $char = $rearranged[$i];
            $expanded = ctype_alpha($char) ? (string) (ord($char) - 55) : $char;

            for ($j = 0, $expLen = strlen($expanded); $j < $expLen; $j++) {
                $remainder = (($remainder * 10) + (int) $expanded[$j]) % 97;
            }
        }

        return $remainder === 1;
    }

    /**
     * Seed placeholder counters above any literal [PREFIX_N] tokens already present in untrusted input.
     *
     * @return array<string, int>
     */
    private function seedExistingPlaceholderCounters(string $input): array
    {
        $counters = [];

        if (preg_match_all('/\[([A-Z0-9_]+)_(\d+)]/', $input, $matches, PREG_SET_ORDER) > 0) {
            foreach ($matches as $match) {
                $prefix = $match[1];
                $index = (int) $match[2];
                $counters[$prefix] = max($counters[$prefix] ?? 0, $index);
            }
        }

        return $counters;
    }

    private function isValidRegex(string $pattern): bool
    {
        set_error_handler(static fn (): bool => true);

        try {
            return preg_match($pattern, '') !== false;
        } finally {
            restore_error_handler();
        }
    }
}
