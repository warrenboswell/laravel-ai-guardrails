<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Tests\Fixtures;

enum DemoOrderStatus: string
{
    case Pending = 'pending';
    case Paid = 'paid';
    case Shipped = 'shipped';
    case Refunded = 'refunded';
    case Draft = 'draft';
}
