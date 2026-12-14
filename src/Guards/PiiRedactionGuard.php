<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use InvalidArgumentException;
use SensitiveParameter;
use WarrenBoswell\LaravelAiGuardrails\Contracts\PiiEntityDetector;
use WarrenBoswell\LaravelAiGuardrails\Results\PiiRedactionResult;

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
     * Extended built-in redaction detector types including IBAN (mod-97), US SSN, UK National Insurance,
     * German Steuer-ID (ISO 7064 mod 11,10), German SVNR (weighted mod-10), and French NIR/INSEE (mod-97).
     *
     * @var list<string>
     */
    public const ALL_TYPES = [
        'api_key',
        'fr_nir',
        'credit_card',
        'iban',
        'ssn',
        'uk_ni',
        'de_steuer_id',
        'de_svnr',
        'email',
        'ipv4',
        'phone',
    ];

    /**
     * @param  list<string>  $defaultTypes
     * @param  array<string, string>  $customPatterns  Map of detector type name (e.g. 'customer_token') => PCRE regex
     * @param  list<string>  $defaultEntityLabels  Optional entity labels forwarded to $entityDetector
     */
    public function __construct(
        private readonly array $defaultTypes = self::DEFAULT_TYPES,
        private readonly array $customPatterns = [],
        private readonly ?PiiEntityDetector $entityDetector = null,
        private readonly array $defaultEntityLabels = [],
    ) {}

    /**
     * Redact PII and secret tokens into reversible numbered placeholders before calling an external LLM.
     *
     * @param  list<string>|null  $types
     * @param  list<string>|null  $entityLabels
     */
    public function redact(
        #[SensitiveParameter] string $input,
        ?array $types = null,
        ?array $entityLabels = null,
    ): PiiRedactionResult {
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

        if (in_array('fr_nir', $baseTypes, true)) {
            $frNirPattern = '/(?<![A-Za-z0-9])[12][ -]?\d{2}[ -]?(?:0[1-9]|1[0-2]|20|62|63)[ -]?(?:\d{2}|2[ABab])[ -]?\d{3}[ -]?\d{3}[ -]?\d{2}(?![A-Za-z0-9])/';
            $text = preg_replace_callback(
                $frNirPattern,
                function (array $matches) use ($assignPlaceholder): string {
                    $candidate = $matches[0];

                    if (! $this->passesFrenchNir($candidate)) {
                        return $candidate;
                    }

                    return $assignPlaceholder('fr_nir', 'FR_NIR', $candidate);
                },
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

        if (in_array('de_steuer_id', $baseTypes, true)) {
            $deSteuerIdPattern = '/(?<!\d)[1-9](?:[ -]?\d){10}(?!\d)/';
            $text = preg_replace_callback(
                $deSteuerIdPattern,
                function (array $matches) use ($assignPlaceholder): string {
                    $candidate = $matches[0];

                    if (! $this->passesGermanSteuerId($candidate)) {
                        return $candidate;
                    }

                    return $assignPlaceholder('de_steuer_id', 'DE_STEUER_ID', $candidate);
                },
                $text,
            ) ?? $text;
        }

        if (in_array('de_svnr', $baseTypes, true)) {
            $deSvnrPattern = '/(?<![A-Za-z0-9])\d{2}[ -]?\d{6}[ -]?[A-Za-z][ -]?\d{3}(?![A-Za-z0-9])/';
            $text = preg_replace_callback(
                $deSvnrPattern,
                function (array $matches) use ($assignPlaceholder): string {
                    $candidate = $matches[0];

                    if (! $this->passesGermanSvnr($candidate)) {
                        return $candidate;
                    }

                    return $assignPlaceholder('de_svnr', 'DE_SVNR', $candidate);
                },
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

        if ($this->entityDetector !== null && $text !== '') {
            $activeLabels = ($entityLabels !== null && $entityLabels !== [])
                ? array_values(array_unique($entityLabels))
                : $this->defaultEntityLabels;

            $detectedSpans = $this->entityDetector->detect(
                $text,
                $activeLabels !== [] ? $activeLabels : null,
            );

            $text = $this->applyEntitySpans($text, $detectedSpans, $assignPlaceholder);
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
     * Verify whether an 11-digit German Tax ID (Steuerliche Identifikationsnummer) passes BZSt frequency and ISO 7064 Mod 11,10 checks.
     */
    public function passesGermanSteuerId(string $steuerId): bool
    {
        $digits = str_replace([' ', '-'], '', $steuerId);

        if (strlen($digits) !== 11 || ! ctype_digit($digits) || $digits[0] === '0') {
            return false;
        }

        $firstTen = substr($digits, 0, 10);

        if (preg_match('/(\d)\1\1/', $firstTen) === 1) {
            return false;
        }

        $counts = [];

        for ($i = 0; $i < 10; $i++) {
            $char = $firstTen[$i];
            $counts[$char] = ($counts[$char] ?? 0) + 1;
        }

        $repeated = array_values(array_filter($counts, static fn (int $count): bool => $count > 1));

        if (count($repeated) !== 1 || ! in_array($repeated[0], [2, 3], true)) {
            return false;
        }

        $product = 10;

        for ($i = 0; $i < 10; $i++) {
            $sum = ((int) $digits[$i] + $product) % 10;

            if ($sum === 0) {
                $sum = 10;
            }

            $product = ($sum * 2) % 11;
        }

        $checkDigit = 11 - $product;

        if ($checkDigit === 10) {
            $checkDigit = 0;
        }

        return $checkDigit === (int) $digits[10];
    }

    /**
     * Verify whether a 12-character German Social Security Number (Sozialversicherungsnummer / RVNR) satisfies the DRV weighted Mod-10 checksum.
     */
    public function passesGermanSvnr(string $svnr): bool
    {
        $compact = strtoupper(str_replace([' ', '-'], '', $svnr));

        if (preg_match('/^(\d{2})(\d{2})(\d{2})\d{2}([A-Z])\d{2}(\d)$/', $compact, $matches) !== 1) {
            return false;
        }

        $areaCode = $matches[1];
        $birthDay = (int) $matches[2];
        $birthMonth = (int) $matches[3];
        $surnameInitial = $matches[4];
        $expectedCheckDigit = (int) $matches[5];

        if ($areaCode === '00' || $birthDay < 1 || $birthDay > 31 || $birthMonth < 1 || $birthMonth > 12) {
            return false;
        }

        $letterDigits = str_pad((string) (ord($surnameInitial) - 64), 2, '0', STR_PAD_LEFT);
        $expanded = substr($compact, 0, 8).$letterDigits.substr($compact, 9, 2);
        $weights = [2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1];
        $sum = 0;

        for ($i = 0; $i < 12; $i++) {
            $product = (int) $expanded[$i] * $weights[$i];
            $sum += intdiv($product, 10) + ($product % 10);
        }

        return ($sum % 10) === $expectedCheckDigit;
    }

    /**
     * Verify whether a 15-character French INSEE / NIR Social Security Number satisfies the official Mod-97 checksum (including Corsica 2A/2B).
     */
    public function passesFrenchNir(string $nir): bool
    {
        $compact = strtoupper(str_replace([' ', '-'], '', $nir));

        if (preg_match('/^[12]\d{2}(?:0[1-9]|1[0-2]|20|62|63)(?:\d{2}|2[AB])\d{6}(\d{2})$/', $compact, $matches) !== 1) {
            return false;
        }

        $key = (int) $matches[1];

        if ($key < 1 || $key > 97) {
            return false;
        }

        $prefix = substr($compact, 0, 13);
        $department = substr($prefix, 5, 2);

        if ($department === '2A') {
            $prefix = substr($prefix, 0, 5).'19'.substr($prefix, 7);
        } elseif ($department === '2B') {
            $prefix = substr($prefix, 0, 5).'18'.substr($prefix, 7);
        }

        $remainder = 0;

        for ($i = 0; $i < 13; $i++) {
            $remainder = (($remainder * 10) + (int) $prefix[$i]) % 97;
        }

        return (97 - $remainder) === $key;
    }

    /**
     * Apply non-overlapping UTF-8 entity spans returned by a PiiEntityDetector while protecting existing [TYPE_N] placeholders.
     *
     * @param  list<array{type: string, value: string, start?: int, end?: int, score?: float}>  $spans
     * @param  callable(string, string, string): string  $assignPlaceholder
     */
    private function applyEntitySpans(string $text, array $spans, callable $assignPlaceholder): string
    {
        if ($spans === []) {
            return $text;
        }

        $textLength = mb_strlen($text, 'UTF-8');
        $placeholderRanges = $this->findPlaceholderCharRanges($text);

        /** @var list<array{start: int, end: int, type: string, prefix: string, value: string, score: float}> $candidates */
        $candidates = [];

        foreach ($spans as $span) {
            $rawType = trim($span['type']);
            $value = $span['value'];

            if ($rawType === '' || $value === '') {
                continue;
            }

            $normalizedType = strtolower((string) preg_replace('/[^a-zA-Z0-9]+/', '_', $rawType));
            $normalizedType = trim($normalizedType, '_');

            if ($normalizedType === '') {
                $normalizedType = 'entity';
            }

            $prefix = strtoupper($normalizedType);
            $score = $span['score'] ?? 1.0;

            if (isset($span['start'], $span['end'])) {
                $start = $span['start'];
                $end = $span['end'];

                if (
                    $start >= 0
                    && $end > $start
                    && $end <= $textLength
                    && mb_substr($text, $start, $end - $start, 'UTF-8') === $value
                ) {
                    $candidates[] = [
                        'start' => $start,
                        'end' => $end,
                        'type' => $normalizedType,
                        'prefix' => $prefix,
                        'value' => $value,
                        'score' => $score,
                    ];
                }

                continue;
            }

            $valueLength = mb_strlen($value, 'UTF-8');
            $searchOffset = 0;

            while ($searchOffset < $textLength) {
                $found = mb_strpos($text, $value, $searchOffset, 'UTF-8');

                if ($found === false) {
                    break;
                }

                $candidates[] = [
                    'start' => $found,
                    'end' => $found + $valueLength,
                    'type' => $normalizedType,
                    'prefix' => $prefix,
                    'value' => $value,
                    'score' => $score,
                ];

                $searchOffset = $found + $valueLength;
            }
        }

        if ($candidates === []) {
            return $text;
        }

        // Remove any candidate overlapping an already-emitted or pre-existing [PREFIX_N] placeholder.
        $safeCandidates = array_values(array_filter(
            $candidates,
            static function (array $candidate) use ($placeholderRanges): bool {
                foreach ($placeholderRanges as $range) {
                    if ($candidate['start'] < $range['end'] && $candidate['end'] > $range['start']) {
                        return false;
                    }
                }

                return true;
            },
        ));

        if ($safeCandidates === []) {
            return $text;
        }

        // Sort left-to-right, breaking ties by longer span then higher confidence score.
        usort($safeCandidates, static function (array $a, array $b): int {
            if ($a['start'] !== $b['start']) {
                return $a['start'] <=> $b['start'];
            }

            $lenA = $a['end'] - $a['start'];
            $lenB = $b['end'] - $b['start'];

            if ($lenA !== $lenB) {
                return $lenB <=> $lenA;
            }

            return $b['score'] <=> $a['score'];
        });

        /** @var list<array{start: int, end: int, placeholder: string}> $replacements */
        $replacements = [];
        $lastEnd = -1;

        foreach ($safeCandidates as $candidate) {
            if ($candidate['start'] < $lastEnd) {
                continue;
            }

            $placeholder = $assignPlaceholder($candidate['type'], $candidate['prefix'], $candidate['value']);
            $replacements[] = [
                'start' => $candidate['start'],
                'end' => $candidate['end'],
                'placeholder' => $placeholder,
            ];
            $lastEnd = $candidate['end'];
        }

        // Splice right-to-left so earlier UTF-8 offsets remain valid.
        for ($i = count($replacements) - 1; $i >= 0; $i--) {
            $replacement = $replacements[$i];
            $text = mb_substr($text, 0, $replacement['start'], 'UTF-8')
                .$replacement['placeholder']
                .mb_substr($text, $replacement['end'], null, 'UTF-8');
        }

        return $text;
    }

    /**
     * Locate UTF-8 character ranges of all [PREFIX_N] placeholders currently in the text.
     *
     * @return list<array{start: int, end: int}>
     */
    private function findPlaceholderCharRanges(string $text): array
    {
        $ranges = [];

        if (preg_match_all('/\[[A-Z0-9_]+_\d+]/', $text, $matches, PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches[0] as $match) {
                $token = $match[0];
                $byteOffset = $match[1];
                $charStart = mb_strlen(substr($text, 0, $byteOffset), 'UTF-8');
                $charLength = mb_strlen($token, 'UTF-8');

                $ranges[] = [
                    'start' => $charStart,
                    'end' => $charStart + $charLength,
                ];
            }
        }

        return $ranges;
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
