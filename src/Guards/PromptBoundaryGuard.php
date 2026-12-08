<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

/** @noinspection PhpClassCanBeReadonlyInspection */
class PromptBoundaryGuard
{
    public function __construct(
        private readonly string $defaultTag = 'sandbox_input',
    ) {}

    /**
     * Strip spoofed opening or closing boundary tags from untrusted text and wrap it safely.
     */
    public function wrap(string $input, ?string $tag = null): string
    {
        $cleanTag = $this->normalizeTag($tag ?? $this->defaultTag);
        $sanitized = $this->strip($input, $cleanTag);

        return "<$cleanTag>\n$sanitized\n</$cleanTag>";
    }

    /**
     * Wrap untrusted text inside a cryptographically suffixed spotlighting tag (<tag_nonce>) so attackers cannot predict the delimiter.
     *
     * @return array{wrapped: string, tag: string, opening_tag: string, closing_tag: string}
     */
    public function wrapWithNonce(string $input, ?string $baseTag = null, int $nonceBytes = 4): array
    {
        $cleanBase = $this->normalizeTag($baseTag ?? $this->defaultTag);
        $bytes = max(2, $nonceBytes);
        $nonceTag = $cleanBase.'_'.bin2hex(random_bytes($bytes));
        $strippedBase = $this->strip($input, $cleanBase);
        $sanitized = $this->strip($strippedBase, $nonceTag);

        return [
            'wrapped' => "<$nonceTag>\n$sanitized\n</$nonceTag>",
            'tag' => $nonceTag,
            'opening_tag' => "<$nonceTag>",
            'closing_tag' => "</$nonceTag>",
        ];
    }

    /**
     * Iteratively remove case-insensitive, nested, unclosed, or zero-width-obfuscated occurrences of the boundary tag.
     */
    public function strip(string $input, ?string $tag = null): string
    {
        $cleanTag = $this->normalizeTag($tag ?? $this->defaultTag);
        $zw = '[\x00\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}\x{FEFF}]*';
        $chars = str_split($cleanTag);
        $interleavedTag = implode(
            $zw,
            array_map(static fn (string $ch): string => preg_quote($ch, '/'), $chars),
        );

        // Matches closed tags (<tag ...>, </tag>) and unclosed fragments (</tag or </tag attr) across nested splits.
        $utf8Pattern = '/<'.$zw.'\s*\/?'.$zw.'\s*'.$interleavedTag.$zw.'(?:(?=[\s>\/])[^<>]*>|(?=$|[\s\/<]))/iu';
        $asciiFallbackPattern = '/<[\x00]*\s*\/?[\x00]*\s*'.preg_quote($cleanTag, '/').'(?:(?=[\s>\/])[^<>]*>|(?=$|[\s\/<]))/i';

        $current = $input;
        $iterations = 0;

        do {
            $previous = $current;
            $replaced = @preg_replace($utf8Pattern, '', $current);

            if ($replaced === null) {
                $replaced = preg_replace($asciiFallbackPattern, '', $current) ?? $current;
            }

            $current = $replaced;
            $iterations++;
        } while ($current !== $previous && $iterations < 25);

        return trim($current);
    }

    private function normalizeTag(string $tag): string
    {
        $cleanTag = preg_replace('/[^a-zA-Z0-9_-]/', '', $tag) ?? '';
        $cleanTag = trim($cleanTag, '-');

        return $cleanTag !== '' ? $cleanTag : 'sandbox_input';
    }
}
