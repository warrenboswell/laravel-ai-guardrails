<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use WarrenBoswell\LaravelAiGuardrails\Results\ArithmeticAuditResult;
use WarrenBoswell\LaravelAiGuardrails\Support\NumberParser;

/** @noinspection PhpClassCanBeReadonlyInspection */
class ArithmeticGuard
{
    public function __construct(
        private readonly float $defaultTolerance = 0.02,
    ) {}

    /**
     * Perform deterministic PHP arithmetic validation against LLM-extracted financial totals and line items.
     *
     * @param  array<string, mixed>  $extracted
     */
    public function verify(array $extracted, ?float $tolerance = null): ArithmeticAuditResult
    {
        $effectiveTolerance = max(0.0, $tolerance ?? $this->defaultTolerance);
        $subtotal = NumberParser::toFloat($extracted['subtotal'] ?? null);
        $discount = NumberParser::toFloat($extracted['discount_amount'] ?? null);
        $shipping = NumberParser::toFloat($extracted['shipping_amount'] ?? null);
        $tax = NumberParser::toFloat($extracted['tax_amount'] ?? null);
        $total = NumberParser::toFloat($extracted['total_amount'] ?? null);
        $currency = is_string($extracted['currency'] ?? null) && $extracted['currency'] !== ''
            ? strtoupper($extracted['currency'])
            : '';
        $prefix = $currency !== '' ? $currency.' ' : '';

        $lineAudit = $this->auditLineItems($extracted['line_items'] ?? null, $effectiveTolerance, $prefix);
        $lineSum = $lineAudit['line_sum'];

        $canAuditGrandTotal = $total !== null && (
            $subtotal !== null
            || $tax !== null
            || $discount !== null
            || $shipping !== null
            || $lineSum !== null
        );
        $canAuditSubtotalVsLines = $subtotal !== null && $lineSum !== null;
        $hasLineMultiplications = $lineAudit['checked_multiplications'] > 0;

        if (! $canAuditGrandTotal && ! $canAuditSubtotalVsLines && ! $hasLineMultiplications) {
            return new ArithmeticAuditResult(
                status: 'not_applicable',
                headline: 'DTO Schema Validated',
                detail: 'No multi-line financial ledger totals detected; JSON types verified cleanly in PHP.',
            );
        }

        $effectiveSubtotal = $subtotal ?? $lineSum ?? 0.0;
        $effectiveDiscount = $discount !== null ? abs($discount) : 0.0;
        $effectiveShipping = $shipping ?? 0.0;
        $effectiveTax = $tax ?? 0.0;
        $computedTotal = null;

        /** @var list<array{type: string, message: string, expected: float, actual: float, discrepancy: float}> $violations */
        $violations = $lineAudit['violations'];
        $primaryHeadline = $violations !== [] ? 'Line-Item Multiplication Drift Caught by PHP' : null;
        $primaryDetail = $violations !== [] ? $violations[0]['message'] : null;
        $primaryDiscrepancy = $violations !== [] ? $violations[0]['discrepancy'] : null;

        if ($canAuditGrandTotal) {
            $computedTotal = round($effectiveSubtotal - $effectiveDiscount + $effectiveShipping + $effectiveTax, 2);
            $totalDelta = round(abs($computedTotal - $total), 2);

            if ($totalDelta > $effectiveTolerance) {
                $formulaDetail = $this->formatGrandTotalMismatch(
                    prefix: $prefix,
                    subtotal: $effectiveSubtotal,
                    discount: $effectiveDiscount,
                    shipping: $effectiveShipping,
                    tax: $effectiveTax,
                    computedTotal: $computedTotal,
                    extractedTotal: $total,
                );

                $violations[] = [
                    'type' => 'grand_total_mismatch',
                    'message' => $formulaDetail,
                    'expected' => $computedTotal,
                    'actual' => $total,
                    'discrepancy' => $totalDelta,
                ];

                if ($primaryHeadline === null) {
                    $primaryHeadline = 'Arithmetic Mismatch Caught by PHP';
                    $primaryDetail = $formulaDetail;
                    $primaryDiscrepancy = $totalDelta;
                }
            }
        }

        if ($canAuditSubtotalVsLines) {
            $lineDelta = round(abs($lineSum - $subtotal), 2);

            if ($lineDelta > $effectiveTolerance) {
                $subtotalMessage = sprintf(
                    'Line items sum to %s%s, whereas extracted subtotal is %s%s.',
                    $prefix,
                    number_format($lineSum, 2),
                    $prefix,
                    number_format($subtotal, 2),
                );

                $violations[] = [
                    'type' => 'line_items_subtotal_mismatch',
                    'message' => $subtotalMessage,
                    'expected' => $lineSum,
                    'actual' => $subtotal,
                    'discrepancy' => $lineDelta,
                ];

                if ($primaryHeadline === null) {
                    $primaryHeadline = 'Line-Item Drift Caught by PHP';
                    $primaryDetail = $subtotalMessage;
                    $primaryDiscrepancy = $lineDelta;
                }
            }
        }

        if ($violations !== [] && $primaryHeadline !== null && $primaryDetail !== null) {
            return new ArithmeticAuditResult(
                status: 'mismatch',
                headline: $primaryHeadline,
                detail: $primaryDetail,
                computedTotal: $computedTotal,
                extractedTotal: $total,
                lineItemsSum: $lineSum,
                discrepancy: $primaryDiscrepancy,
                violations: $violations,
            );
        }

        $verifiedDetail = $this->formatVerifiedDetail(
            prefix: $prefix,
            canAuditGrandTotal: $canAuditGrandTotal,
            subtotal: $effectiveSubtotal,
            discount: $effectiveDiscount,
            shipping: $effectiveShipping,
            tax: $effectiveTax,
            total: $total,
            lineSum: $lineSum,
            countedLineTotals: $lineAudit['counted_line_totals'],
            checkedMultiplications: $lineAudit['checked_multiplications'],
        );

        return new ArithmeticAuditResult(
            status: 'verified',
            headline: 'PHP Arithmetic Check Passed',
            detail: $verifiedDetail,
            computedTotal: $computedTotal,
            extractedTotal: $total,
            lineItemsSum: $lineSum,
            discrepancy: 0.0,
            violations: [],
        );
    }

    /**
     * @return array{
     *     checked_multiplications: int,
     *     counted_line_totals: int,
     *     line_sum: float|null,
     *     violations: list<array{type: string, message: string, expected: float, actual: float, discrepancy: float}>
     * }
     */
    private function auditLineItems(mixed $lineItems, float $tolerance, string $prefix): array
    {
        if (! is_array($lineItems) || $lineItems === []) {
            return [
                'checked_multiplications' => 0,
                'counted_line_totals' => 0,
                'line_sum' => null,
                'violations' => [],
            ];
        }

        $checkedMultiplications = 0;
        $countedLineTotals = 0;
        $sum = 0.0;
        $violations = [];

        foreach ($lineItems as $index => $item) {
            if (! is_array($item)) {
                continue;
            }

            $quantity = NumberParser::toFloat($item['quantity'] ?? null, 4);
            $unitPrice = NumberParser::toFloat($item['unit_price'] ?? null, 4);
            $lineTotal = NumberParser::toFloat($item['line_total'] ?? null);

            if ($lineTotal !== null) {
                $sum += $lineTotal;
                $countedLineTotals++;
            }

            if ($quantity === null || $unitPrice === null || $lineTotal === null) {
                continue;
            }

            $checkedMultiplications++;
            $expected = round($quantity * $unitPrice, 2);
            $discrepancy = round(abs($expected - $lineTotal), 2);

            if ($discrepancy > $tolerance) {
                $label = is_string($item['description'] ?? null) && $item['description'] !== ''
                    ? $item['description']
                    : '#'.((int) $index + 1);

                $violations[] = [
                    'type' => 'line_item_multiplication',
                    'message' => sprintf(
                        'Line item "%s" calculates %s × %s%s = %s%s, which does not match extracted line_total %s%s.',
                        $label,
                        rtrim(rtrim(number_format($quantity, 4, '.', ''), '0'), '.'),
                        $prefix,
                        number_format($unitPrice, 2),
                        $prefix,
                        number_format($expected, 2),
                        $prefix,
                        number_format($lineTotal, 2),
                    ),
                    'expected' => $expected,
                    'actual' => $lineTotal,
                    'discrepancy' => $discrepancy,
                ];
            }
        }

        return [
            'checked_multiplications' => $checkedMultiplications,
            'counted_line_totals' => $countedLineTotals,
            'line_sum' => $countedLineTotals > 0 ? round($sum, 2) : null,
            'violations' => $violations,
        ];
    }

    private function formatGrandTotalMismatch(
        string $prefix,
        float $subtotal,
        float $discount,
        float $shipping,
        float $tax,
        float $computedTotal,
        float $extractedTotal,
    ): string {
        $terms = [sprintf('Subtotal (%s%s)', $prefix, number_format($subtotal, 2))];

        if ($discount !== 0.0) {
            $terms[] = sprintf('- Discount (%s%s)', $prefix, number_format($discount, 2));
        }

        if ($shipping !== 0.0) {
            $terms[] = sprintf('+ Shipping (%s%s)', $prefix, number_format($shipping, 2));
        }

        $terms[] = sprintf('+ Tax (%s%s)', $prefix, number_format($tax, 2));

        return sprintf(
            '%s = %s%s, which does not match extracted total %s%s.',
            implode(' ', $terms),
            $prefix,
            number_format($computedTotal, 2),
            $prefix,
            number_format($extractedTotal, 2),
        );
    }

    private function formatVerifiedDetail(
        string $prefix,
        bool $canAuditGrandTotal,
        float $subtotal,
        float $discount,
        float $shipping,
        float $tax,
        ?float $total,
        ?float $lineSum,
        int $countedLineTotals,
        int $checkedMultiplications,
    ): string {
        if ($canAuditGrandTotal && $total !== null) {
            $parts = [sprintf('%s%s', $prefix, number_format($subtotal, 2))];

            if ($discount !== 0.0) {
                $parts[] = sprintf('- %s%s', $prefix, number_format($discount, 2));
            }

            if ($shipping !== 0.0) {
                $parts[] = sprintf('+ %s%s', $prefix, number_format($shipping, 2));
            }

            $parts[] = sprintf('+ %s%s', $prefix, number_format($tax, 2));

            return sprintf(
                '%s = %s%s verified deterministically.',
                implode(' ', $parts),
                $prefix,
                number_format($total, 2),
            );
        }

        if ($lineSum !== null) {
            return sprintf(
                'Line items sum %s%s verified deterministically across %d item(s).',
                $prefix,
                number_format($lineSum, 2),
                max(1, $countedLineTotals),
            );
        }

        return sprintf('%d line-item multiplication(s) verified deterministically.', $checkedMultiplications);
    }
}
