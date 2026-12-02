<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Support;

use Illuminate\Contracts\Support\Arrayable;
use JsonSerializable;
use stdClass;

class RecordNormalizer
{
    /**
     * Normalize an array, Eloquent Model / Arrayable, Query Builder stdClass, or JsonSerializable DTO to an associative array.
     *
     * @return array<string, mixed>|null
     */
    public static function toArray(mixed $record): ?array
    {
        if (is_array($record)) {
            /** @var array<string, mixed> $record */
            return $record;
        }

        if ($record instanceof Arrayable) {
            /** @var array<string, mixed> $converted */
            $converted = $record->toArray();

            return $converted;
        }

        if ($record instanceof stdClass) {
            /** @var array<string, mixed> $vars */
            $vars = get_object_vars($record);

            return $vars;
        }

        if ($record instanceof JsonSerializable) {
            $serialized = $record->jsonSerialize();

            if (is_array($serialized)) {
                /** @var array<string, mixed> $serialized */
                return $serialized;
            }

            return null;
        }

        return null;
    }
}
