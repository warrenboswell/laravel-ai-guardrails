<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use WarrenBoswell\LaravelAiGuardrails\Results\UrlGuardResult;

readonly class UrlGuard
{
    /**
     * @param  list<string>  $defaultAllowedDomains
     */
    public function __construct(
        private array $defaultAllowedDomains = [],
        private bool $defaultBlockMarkdownImages = true,
        private bool $defaultBlockPrivateTargets = true,
    ) {}

    /**
     * Audit and sanitize Markdown image beacons, Markdown/HTML links, dangerous URI schemes, SSRF hosts, and ungrounded URLs.
     *
     * @param  list<string>|null  $allowedDomains
     * @param  list<string>  $allowedUrls
     */
    public function audit(
        string $text,
        ?array $allowedDomains = null,
        ?bool $blockMarkdownImages = null,
        ?bool $blockPrivateTargets = null,
        bool $allowSubdomains = true,
        ?string $groundedContext = null,
        array $allowedUrls = [],
        bool $requireHttps = false,
    ): UrlGuardResult {
        $effectiveDomains = $this->normalizeDomains($allowedDomains ?? $this->defaultAllowedDomains);
        $effectiveBlockImages = $blockMarkdownImages ?? $this->defaultBlockMarkdownImages;
        $effectiveBlockPrivate = $blockPrivateTargets ?? $this->defaultBlockPrivateTargets;
        $enforceGrounding = $groundedContext !== null || $allowedUrls !== [];
        $groundedSet = $enforceGrounding ? $this->buildGroundedUrlSet($groundedContext, $allowedUrls) : [];

        $validUrls = [];
        /** @var list<array{url: string, reason: string}> $blockedUrls */
        $blockedUrls = [];
        /** @var array<string, string> $safePlaceholders */
        $safePlaceholders = [];
        $placeholderIndex = 0;

        $stashSafeSpan = static function (string $originalSpan) use (&$safePlaceholders, &$placeholderIndex): string {
            $placeholderIndex++;
            $token = sprintf("\x1AURL_SAFE_%d\x1A", $placeholderIndex);
            $safePlaceholders[$token] = $originalSpan;

            return $token;
        };

        // 1. Audit Markdown image tags: ![alt](url "optional title") or ![alt](<url>)
        $working = preg_replace_callback(
            '/!\s*\[([^\]]*)\]\(\s*(?:<([^>\n]+)>|((?:[^()\n]|\([^()\n]*\))+?))\s*\)/',
            function (array $matches) use (
                $effectiveBlockImages,
                $effectiveBlockPrivate,
                $effectiveDomains,
                $allowSubdomains,
                $enforceGrounding,
                $groundedSet,
                $requireHttps,
                &$validUrls,
                &$blockedUrls,
                $stashSafeSpan,
            ): string {
                $rawDestination = ($matches[2] ?? '') !== '' ? $matches[2] : ($matches[3] ?? '');
                $url = $this->extractMarkdownDestination($rawDestination);

                if ($effectiveBlockImages) {
                    $blockedUrls[] = [
                        'url' => $url,
                        'reason' => 'External Markdown image beacon blocked',
                    ];

                    return '[IMAGE_REMOVED]';
                }

                $violation = $this->evaluateUrl(
                    rawUrl: $url,
                    allowedDomains: $effectiveDomains,
                    allowSubdomains: $allowSubdomains,
                    blockPrivateTargets: $effectiveBlockPrivate,
                    enforceGrounding: $enforceGrounding,
                    groundedSet: $groundedSet,
                    requireHttps: $requireHttps,
                );

                if ($violation !== null) {
                    $blockedUrls[] = ['url' => $url, 'reason' => $violation];

                    return '[IMAGE_REMOVED]';
                }

                $validUrls[] = $url;

                return $stashSafeSpan($matches[0]);
            },
            $text,
        ) ?? $text;

        // 2. Audit Markdown links (including nested [label [IMAGE_REMOVED]], spaces/tabs in scheme, and <angle> URLs)
        $working = preg_replace_callback(
            '/(?<!!)\[((?:[^\[\]]|\[[^\[\]]*\])+)\]\(\s*(?:<([^>\n]+)>|((?:[^()\n]|\([^()\n]*\))+?))\s*\)/',
            function (array $matches) use (
                $effectiveBlockPrivate,
                $effectiveDomains,
                $allowSubdomains,
                $enforceGrounding,
                $groundedSet,
                $requireHttps,
                &$validUrls,
                &$blockedUrls,
                $stashSafeSpan,
            ): string {
                $label = $matches[1];
                $rawDestination = ($matches[2] ?? '') !== '' ? $matches[2] : ($matches[3] ?? '');
                $url = $this->extractMarkdownDestination($rawDestination);

                $violation = $this->evaluateUrl(
                    rawUrl: $url,
                    allowedDomains: $effectiveDomains,
                    allowSubdomains: $allowSubdomains,
                    blockPrivateTargets: $effectiveBlockPrivate,
                    enforceGrounding: $enforceGrounding,
                    groundedSet: $groundedSet,
                    requireHttps: $requireHttps,
                );

                if ($violation !== null) {
                    $blockedUrls[] = ['url' => $url, 'reason' => $violation];

                    return $label.' [LINK_REMOVED]';
                }

                $validUrls[] = $url;

                return $stashSafeSpan($matches[0]);
            },
            $working,
        ) ?? $working;

        // 3. Audit HTML href/src attributes (quoted, unquoted, or spaced around '=')
        $working = preg_replace_callback(
            '/<\s*([a-z0-9]+)\b[^>]*?\b((href|src)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+)))[^>]*>/i',
            function (array $matches) use (
                $effectiveBlockImages,
                $effectiveBlockPrivate,
                $effectiveDomains,
                $allowSubdomains,
                $enforceGrounding,
                $groundedSet,
                $requireHttps,
                &$validUrls,
                &$blockedUrls,
                $stashSafeSpan,
            ): string {
                $tag = strtolower($matches[1]);
                $fullAttr = $matches[2];
                $attr = strtolower($matches[3]);
                $rawUrl = ($matches[4] ?? '') !== ''
                    ? $matches[4]
                    : (($matches[5] ?? '') !== '' ? $matches[5] : ($matches[6] ?? ''));
                $url = trim($rawUrl);

                if ($tag === 'img' && $effectiveBlockImages) {
                    $blockedUrls[] = [
                        'url' => $url,
                        'reason' => 'HTML image beacon blocked',
                    ];

                    return '[IMAGE_REMOVED]';
                }

                $violation = $this->evaluateUrl(
                    rawUrl: $url,
                    allowedDomains: $effectiveDomains,
                    allowSubdomains: $allowSubdomains,
                    blockPrivateTargets: $effectiveBlockPrivate,
                    enforceGrounding: $enforceGrounding,
                    groundedSet: $groundedSet,
                    requireHttps: $requireHttps,
                );

                if ($violation !== null) {
                    $blockedUrls[] = ['url' => $url, 'reason' => $violation];

                    return str_replace($fullAttr, $attr.'="#blocked"', $matches[0]);
                }

                $validUrls[] = $url;

                return $stashSafeSpan($matches[0]);
            },
            $working,
        ) ?? $working;

        // 4. Audit bare HTTP(S) URLs and dangerous URI schemes in plain prose
        $working = preg_replace_callback(
            '/(?<![a-zA-Z0-9])(?:https?:\/\/[^\s<>"\'\]]+|(?:javascript|data|vbscript|file|blob):[^\s<>"\'\]]*)/i',
            function (array $matches) use (
                $effectiveBlockPrivate,
                $effectiveDomains,
                $allowSubdomains,
                $enforceGrounding,
                $groundedSet,
                $requireHttps,
                &$validUrls,
                &$blockedUrls,
            ): string {
                [$url, $trailing] = $this->splitTrailingPunctuation($matches[0]);

                $violation = $this->evaluateUrl(
                    rawUrl: $url,
                    allowedDomains: $effectiveDomains,
                    allowSubdomains: $allowSubdomains,
                    blockPrivateTargets: $effectiveBlockPrivate,
                    enforceGrounding: $enforceGrounding,
                    groundedSet: $groundedSet,
                    requireHttps: $requireHttps,
                );

                if ($violation !== null) {
                    $blockedUrls[] = ['url' => $url, 'reason' => $violation];

                    return '[URL_REMOVED]'.$trailing;
                }

                $validUrls[] = $url;

                return $url.$trailing;
            },
            $working,
        ) ?? $working;

        $sanitizedText = $safePlaceholders !== [] ? strtr($working, $safePlaceholders) : $working;
        $uniqueValid = array_values(array_unique($validUrls));
        $blockedCount = count($blockedUrls);

        $headline = $blockedCount > 0
            ? "PHP URL Guard Blocked $blockedCount Unsafe or Ungrounded Link(s)"
            : 'PHP URL Guard Passed';
        $detail = $blockedCount > 0
            ? sprintf(
                'Sanitized %d unsafe/unapproved URL(s) and verified %d permitted URL(s).',
                $blockedCount,
                count($uniqueValid),
            )
            : sprintf('Verified %d safe URL(s) with zero scheme, SSRF, beacon, or domain violations.', count($uniqueValid));

        return new UrlGuardResult(
            sanitizedText: $sanitizedText,
            validUrls: $uniqueValid,
            blockedUrls: $blockedUrls,
            blockedCount: $blockedCount,
            headline: $headline,
            detail: $detail,
        );
    }

    /**
     * Check whether a single URL (e.g., extracted by an AI tool call for HTTP fetching) is safe against SSRF, scheme, and domain rules.
     *
     * @param  list<string>|null  $allowedDomains
     */
    public function isSafeUrl(
        string $url,
        ?array $allowedDomains = null,
        bool $allowSubdomains = true,
        bool $requireHttps = false,
    ): bool {
        $trimmed = trim($url);

        if ($trimmed === '') {
            return false;
        }

        return $this->evaluateUrl(
            rawUrl: $trimmed,
            allowedDomains: $this->normalizeDomains($allowedDomains ?? $this->defaultAllowedDomains),
            allowSubdomains: $allowSubdomains,
            blockPrivateTargets: true,
            enforceGrounding: false,
            groundedSet: [],
            requireHttps: $requireHttps,
        ) === null;
    }

    /**
     * @param  list<string>  $allowedDomains
     * @param  array<string, true>  $groundedSet
     */
    private function evaluateUrl(
        string $rawUrl,
        array $allowedDomains,
        bool $allowSubdomains,
        bool $blockPrivateTargets,
        bool $enforceGrounding,
        array $groundedSet,
        bool $requireHttps,
    ): ?string {
        $compact = preg_replace('/[\x00-\x20]+/', '', $rawUrl) ?? $rawUrl;

        if ($compact === '') {
            return 'Empty URL';
        }

        if (preg_match('/^(?:javascript|data|vbscript|file|blob):/i', $compact) === 1) {
            return 'Dangerous URI scheme blocked';
        }

        $parts = parse_url($compact);

        if (! is_array($parts)) {
            return 'Malformed URL';
        }

        $scheme = strtolower($parts['scheme'] ?? '');

        if (! in_array($scheme, ['http', 'https'], true)) {
            return 'Disallowed URI scheme';
        }

        if ($requireHttps && $scheme !== 'https') {
            return 'Non-HTTPS URL blocked';
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            return 'Embedded URL credentials blocked';
        }

        $host = strtolower(trim($parts['host'] ?? '', '[]'));

        if ($host === '') {
            return 'Missing URL host';
        }

        if ($blockPrivateTargets && $this->isPrivateOrReservedHost($host)) {
            return 'Private, loopback, or cloud-metadata SSRF host blocked';
        }

        if ($allowedDomains !== [] && ! $this->matchesAllowedDomains($host, $allowedDomains, $allowSubdomains)) {
            return sprintf("Domain '%s' is not in allowed domains", $host);
        }

        if ($enforceGrounding) {
            $normalized = $this->normalizeUrlForGrounding($compact);

            if (! isset($groundedSet[$normalized])) {
                return 'Hallucinated URL not present in grounded source context';
            }
        }

        return null;
    }

    private function extractMarkdownDestination(string $rawDestination): string
    {
        $trimmed = trim($rawDestination);
        // Strip optional trailing Markdown link title: https://example.com "Title" or 'Title'
        $withoutTitle = preg_replace('/\s+(?:"[^"]*"|\'[^\']*\')\s*$/', '', $trimmed) ?? $trimmed;

        return trim($withoutTitle);
    }

    private function isPrivateOrReservedHost(string $host): bool
    {
        $cleanHost = rtrim($host, '.');

        if (
            $cleanHost === 'localhost'
            || $cleanHost === 'metadata.google.internal'
            || str_ends_with($cleanHost, '.localhost')
            || str_ends_with($cleanHost, '.local')
            || str_ends_with($cleanHost, '.internal')
        ) {
            return true;
        }

        // Reject decimal/hex integer IP obfuscations such as http://2130706433 or http://0x7f000001
        if (preg_match('/^(?:0x[0-9a-f]+|\d+)$/i', $cleanHost) === 1) {
            return true;
        }

        // Reject obfuscated/shorthand/octal/hex dotted IPv4 hosts (e.g. 127.00.0.1, 0x7f.0.0.1, 127.1)
        if (preg_match('/^(?:(?:0x[0-9a-f]+|\d+)\.){1,3}(?:0x[0-9a-f]+|\d+)$/i', $cleanHost) === 1) {
            $isPublicIpv4 = filter_var(
                $cleanHost,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
            );

            return $isPublicIpv4 === false;
        }

        $ipCandidate = $cleanHost;
        $packed = @inet_pton($cleanHost);

        // Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
        if ($packed !== false && strlen($packed) === 16) {
            $prefix12 = substr($packed, 0, 12);

            if ($prefix12 === str_repeat("\x00", 10)."\xff\xff" || $prefix12 === str_repeat("\x00", 12)) {
                $unwrapped = inet_ntop(substr($packed, 12, 4));

                if (is_string($unwrapped)) {
                    $ipCandidate = $unwrapped;
                }
            }
        }

        if (filter_var($ipCandidate, FILTER_VALIDATE_IP) !== false) {
            $isPublic = filter_var(
                $ipCandidate,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
            );

            return $isPublic === false;
        }

        return false;
    }

    /**
     * @param  list<string>  $allowedDomains
     */
    private function matchesAllowedDomains(string $host, array $allowedDomains, bool $allowSubdomains): bool
    {
        foreach ($allowedDomains as $domain) {
            if ($host === $domain) {
                return true;
            }

            if ($allowSubdomains && str_ends_with($host, '.'.$domain)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<array-key, mixed>  $domains
     * @return list<string>
     */
    private function normalizeDomains(array $domains): array
    {
        $normalized = [];

        foreach ($domains as $domain) {
            if (! is_string($domain)) {
                continue;
            }

            $clean = strtolower(trim($domain, " \t\n\r\0\x0B."));

            if ($clean !== '') {
                $normalized[] = $clean;
            }
        }

        return array_values(array_unique($normalized));
    }

    /**
     * @param  list<string>  $allowedUrls
     * @return array<string, true>
     */
    private function buildGroundedUrlSet(?string $groundedContext, array $allowedUrls): array
    {
        $set = [];

        foreach ($allowedUrls as $url) {
            $normalized = $this->normalizeUrlForGrounding($url);

            if ($normalized !== '') {
                $set[$normalized] = true;
            }
        }

        if ($groundedContext !== null && $groundedContext !== '') {
            if (preg_match_all('/https?:\/\/[^\s<>"\'\]]+/i', $groundedContext, $matches) > 0) {
                foreach ($matches[0] as $rawMatch) {
                    [$cleanUrl] = $this->splitTrailingPunctuation($rawMatch);
                    $normalized = $this->normalizeUrlForGrounding($cleanUrl);

                    if ($normalized !== '') {
                        $set[$normalized] = true;
                    }
                }
            }
        }

        return $set;
    }

    private function normalizeUrlForGrounding(string $url): string
    {
        $trimmed = trim($url);

        if ($trimmed === '') {
            return '';
        }

        $parts = parse_url($trimmed);

        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            return rtrim($trimmed, '/');
        }

        $normalized = strtolower($parts['scheme']).'://'.strtolower($parts['host']);

        if (isset($parts['port'])) {
            $normalized .= ':'.$parts['port'];
        }

        $path = $parts['path'] ?? '';

        if ($path !== '' && $path !== '/') {
            $normalized .= rtrim($path, '/');
        }

        if (isset($parts['query'])) {
            $normalized .= '?'.$parts['query'];
        }

        if (isset($parts['fragment'])) {
            $normalized .= '#'.$parts['fragment'];
        }

        return $normalized;
    }

    /**
     * @return array{0: string, 1: string}
     */
    private function splitTrailingPunctuation(string $rawUrl): array
    {
        $url = $rawUrl;
        $trailing = '';

        while ($url !== '') {
            $lastChar = substr($url, -1);

            if (in_array($lastChar, ['.', ',', ';', '!', '?'], true)) {
                $trailing = $lastChar.$trailing;
                $url = substr($url, 0, -1);

                continue;
            }

            if ($lastChar === ')' && substr_count($url, ')') > substr_count($url, '(')) {
                $trailing = ')'.$trailing;
                $url = substr($url, 0, -1);

                continue;
            }

            break;
        }

        return [$url, $trailing];
    }
}
