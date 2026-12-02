<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Support;

class NumberParser
{
    /**
     * Normalize an integer, float, or US/European currency-formatted string into a rounded float.
     */
    public static function toFloat(mixed $value, int $precision = 2): ?float
    {
        if (is_int($value) || is_float($value)) {
            if (! is_finite((float) $value)) {
                return null;
            }

            $rounded = round((float) $value, $precision);

            return $rounded === 0.0 ? 0.0 : $rounded;
        }

        if (! is_string($value)) {
            return null;
        }

        // Normalize Unicode minus signs and non-breaking/thin whitespace to ASCII equivalents.
        $normalizedSpaces = str_replace(
            ["\u{00A0}", "\u{202F}", "\u{2009}", "\u{2007}", "\u{2212}"],
            [' ', ' ', ' ', ' ', '-'],
            $value,
        );
        $trimmed = trim($normalizedSpaces);

        if ($trimmed === '') {
            return null;
        }

        // Strip 3-letter ISO-4217 currency codes and common currency symbols before checking accounting parentheses.
        $withoutIso = preg_replace(
            '/\b(?:GBP|USD|EUR|CAD|AUD|NZD|CHF|JPY|INR|SGD|HKD|SEK|NOK|DKK|PLN|CZK|HUF|RON|ZAR|MXN|BRL|AED|SAR|QAR|ILS|KRW|CNY|RMB|TWD|THB|MYR|IDR|PHP|VND|TRY|NGN|KES|ARS|CLP|COP|PEN)\b/i',
            '',
            $trimmed,
        ) ?? $trimmed;

        $withoutSymbols = str_replace(
            ['£', '$', '€', '¥', '₹', '₩', '₪', '₫', '₱', '₦', '₴', '฿', '₺'],
            '',
            $withoutIso,
        );
        $cleaned = trim($withoutSymbols);

        if ($cleaned === '') {
            return null;
        }

        $isNegative = false;

        if (str_starts_with($cleaned, '-') && str_ends_with($cleaned, ')') && str_contains($cleaned, '(')) {
            $isNegative = true;
            $cleaned = trim(substr($cleaned, 1));
        }

        if (str_starts_with($cleaned, '(') && str_ends_with($cleaned, ')')) {
            $isNegative = true;
            $cleaned = trim(substr($cleaned, 1, -1));
        }

        $compact = str_replace(' ', '', $cleaned);

        if ($compact === '') {
            return null;
        }

        $resolved = self::normalizeSeparators($compact);

        if ($resolved === null || ! is_numeric($resolved)) {
            return null;
        }

        $number = (float) $resolved;

        if (! is_finite($number)) {
            return null;
        }

        if ($isNegative && $number > 0) {
            $number *= -1;
        }

        $rounded = round($number, $precision);

        return $rounded === 0.0 ? 0.0 : $rounded;
    }

    private static function normalizeSeparators(string $compact): ?string
    {
        $hasComma = str_contains($compact, ',');
        $hasDot = str_contains($compact, '.');

        if ($hasComma && $hasDot) {
            $lastComma = strrpos($compact, ',');
            $lastDot = strrpos($compact, '.');

            if ($lastComma === false || $lastDot === false) {
                return null;
            }

            if ($lastComma > $lastDot) {
                // European format: 1.258,80 -> comma is decimal, dot is 3-digit thousands grouping
                if (preg_match('/^[+-]?\d{1,3}(?:\.\d{3})+,\d+$/', $compact) !== 1) {
                    return null;
                }

                return str_replace(',', '.', str_replace('.', '', $compact));
            }

            // US/UK format: 1,258.80 -> dot is decimal, comma is 3-digit thousands grouping
            if (preg_match('/^[+-]?\d{1,3}(?:,\d{3})+\.\d+$/', $compact) !== 1) {
                return null;
            }

            return str_replace(',', '', $compact);
        }

        if ($hasComma) {
            $commaCount = substr_count($compact, ',');

            if ($commaCount > 1) {
                return preg_match('/^[+-]?\d{1,3}(?:,\d{3})+$/', $compact) === 1
                    ? str_replace(',', '', $compact)
                    : null;
            }

            $unsigned = ltrim($compact, '+-');
            $parts = explode(',', $unsigned);
            $fractional = $parts[1] ?? '';

            if ($fractional === '' || ! ctype_digit($fractional)) {
                return null;
            }

            // "0,125" or 1-2/4+ fractional digits ("125,50", "99,5") -> European decimal comma
            if (str_starts_with($unsigned, '0,') || strlen($fractional) !== 3) {
                return str_replace(',', '.', $compact);
            }

            // Exactly 3 digits after single comma (e.g. "1,200" or "12,500") -> standard thousands separator
            return preg_match('/^[+-]?\d{1,3},\d{3}$/', $compact) === 1
                ? str_replace(',', '', $compact)
                : str_replace(',', '.', $compact);
        }

        if ($hasDot && substr_count($compact, '.') > 1) {
            return preg_match('/^[+-]?\d{1,3}(?:\.\d{3})+$/', $compact) === 1
                ? str_replace('.', '', $compact)
                : null;
        }

        return $compact;
    }
}
