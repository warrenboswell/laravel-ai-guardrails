<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Guards;

use WarrenBoswell\LaravelAiGuardrails\Results\UrlGuardResult;

readonly class UrlGuard
{
    /**
     * Non-globally-routable IPv4 special-purpose ranges (RFC 6890 and updates)
     * layered on top of PHP's FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE.
     *
     * @var list<array{0: string, 1: int}>
     */
    private const NON_PUBLIC_IPV4_CIDRS = [
        ['0.0.0.0', 8],       // RFC 1122: "This host on this network"
        ['10.0.0.0', 8],      // RFC 1918: Private-Use
        ['100.64.0.0', 10],   // RFC 6598: Shared Address Space (CGNAT)
        ['127.0.0.0', 8],     // RFC 1122: Loopback
        ['169.254.0.0', 16],  // RFC 3927: Link-Local / Cloud Metadata
        ['172.16.0.0', 12],   // RFC 1918: Private-Use
        ['192.0.0.0', 24],    // RFC 6890: IETF Protocol Assignments
        ['192.0.2.0', 24],    // RFC 5737: Documentation (TEST-NET-1)
        ['192.88.99.0', 24],  // RFC 7526: Deprecated 6to4 Relay Anycast
        ['192.168.0.0', 16],  // RFC 1918: Private-Use
        ['198.18.0.0', 15],   // RFC 2544: Benchmarking
        ['198.51.100.0', 24], // RFC 5737: Documentation (TEST-NET-2)
        ['203.0.113.0', 24],  // RFC 5737: Documentation (TEST-NET-3)
        ['224.0.0.0', 4],     // RFC 5771: Multicast
        ['240.0.0.0', 4],     // RFC 1112 / RFC 919: Reserved & Limited Broadcast (255.255.255.255)
    ];

    /**
     * Non-globally-routable IPv6 special-purpose ranges (RFC 6890 and updates)
     * checked after unwrapping IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) forms.
     *
     * @var list<array{0: string, 1: int}>
     */
    private const NON_PUBLIC_IPV6_CIDRS = [
        ['::', 128],          // RFC 4291: Unspecified
        ['::1', 128],         // RFC 4291: Loopback
        ['::ffff:0:0:0', 96], // RFC 2765: IPv4-Translated (SIIT)
        ['64:ff9b::', 96],    // RFC 6052: IPv4-IPv6 Translation (Well-Known NAT64)
        ['64:ff9b:1::', 48],  // RFC 8215: Local-Use IPv4-IPv6 Translation (NAT64)
        ['100::', 64],        // RFC 6666: Discard-Only
        ['2001::', 32],       // RFC 4380: Teredo
        ['2001:2::', 48],     // RFC 5180: Benchmarking
        ['2001:10::', 28],    // RFC 4843: Deprecated ORCHID
        ['2001:20::', 28],    // RFC 7343: ORCHIDv2 (non-routable)
        ['2001:30::', 28],    // RFC 9374: Drone Remote ID Protocol Entity Tags
        ['2001:db8::', 32],   // RFC 3849: Documentation
        ['2002::', 16],       // RFC 3056 / RFC 7526: 6to4
        ['3fff::', 20],       // RFC 9637: Documentation
        ['5f00::', 16],       // RFC 9602: Segment Routing (SRv6) SIDs
        ['fc00::', 7],        // RFC 4193: Unique-Local (ULA)
        ['fe80::', 10],       // RFC 4291: Link-Local Unicast
        ['fec0::', 10],       // RFC 3879: Deprecated Site-Local
        ['ff00::', 8],        // RFC 4291: Multicast
    ];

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
            '/!\s*\[([^]]*)]\(\s*(?:<([^>\n]+)>|((?:[^()\n]|\([^()\n]*\))+?))\s*\)/',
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
            '/(?<!!)\[((?:[^][]|\[[^][]*])+)]\(\s*(?:<([^>\n]+)>|((?:[^()\n]|\([^()\n]*\))+?))\s*\)/',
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
            '/(?<![a-zA-Z0-9])(?:https?:\/\/(?:\[[^\s<>"\'\]]+\][^\s<>"\'\]]*|[^\s<>"\'\]]+)|(?:javascript|data|vbscript|file|blob):[^\s<>"\'\]]*)/i',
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

        $rawHost = strtolower($parts['host'] ?? '');

        if ($rawHost === '') {
            return 'Missing URL host';
        }

        $isBracketed = str_starts_with($rawHost, '[') && str_ends_with($rawHost, ']');

        if (! $isBracketed && (str_contains($rawHost, '[') || str_contains($rawHost, ']'))) {
            return 'Malformed URL';
        }

        $host = $isBracketed ? substr($rawHost, 1, -1) : $rawHost;

        if ($host === '' || str_contains($host, '[') || str_contains($host, ']')) {
            return 'Malformed URL';
        }

        if ($blockPrivateTargets && $this->isPrivateOrReservedHost($host)) {
            return 'Private, loopback, or cloud-metadata SSRF host blocked';
        }

        if ($isBracketed || str_contains($host, ':')) {
            $ipWithoutZone = str_contains($host, '%') ? explode('%', $host, 2)[0] : $host;

            if ($ipWithoutZone === '' || @inet_pton($ipWithoutZone) === false) {
                return 'Malformed URL';
            }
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

        // Reject zone-scoped IP literals such as fe80::1%25eth0 or ::1%lo
        if (str_contains($cleanHost, '%')) {
            [$beforeZone] = explode('%', $cleanHost, 2);

            if ($beforeZone !== '' && @inet_pton($beforeZone) !== false) {
                return true;
            }
        }

        // Reject obfuscated/shorthand/octal/hex dotted IPv4 hosts (e.g. 127.00.0.1, 0x7f.0.0.1, 127.1)
        if (preg_match('/^(?:(?:0x[0-9a-f]+|\d+)\.){1,3}(?:0x[0-9a-f]+|\d+)$/i', $cleanHost) === 1) {
            if (filter_var($cleanHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                return true;
            }
        }

        $packed = @inet_pton($cleanHost);

        if ($packed !== false) {
            return $this->isNonPublicPackedIp($packed);
        }

        return false;
    }

    private function isNonPublicPackedIp(string $packed): bool
    {
        $length = strlen($packed);

        if ($length === 16) {
            $prefix12 = substr($packed, 0, 12);

            // Unwrap IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) IPv6 addresses
            if ($prefix12 === str_repeat("\x00", 10)."\xff\xff" || $prefix12 === str_repeat("\x00", 12)) {
                return $this->isNonPublicPackedIp(substr($packed, 12, 4));
            }

            foreach (self::NON_PUBLIC_IPV6_CIDRS as [$subnet, $prefixLength]) {
                if ($this->isPackedIpInCidr($packed, $subnet, $prefixLength)) {
                    return true;
                }
            }

            $canonical = inet_ntop($packed);

            return ! is_string($canonical) || filter_var(
                $canonical,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
            ) === false;
        }

        if ($length === 4) {
            foreach (self::NON_PUBLIC_IPV4_CIDRS as [$subnet, $prefixLength]) {
                if ($this->isPackedIpInCidr($packed, $subnet, $prefixLength)) {
                    return true;
                }
            }

            $canonical = inet_ntop($packed);

            return ! is_string($canonical) || filter_var(
                $canonical,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
            ) === false;
        }

        return true;
    }

    private function isPackedIpInCidr(string $packedIp, string $subnet, int $prefixLength): bool
    {
        $packedSubnet = @inet_pton($subnet);
        $ipLength = strlen($packedIp);

        if ($packedSubnet === false || strlen($packedSubnet) !== $ipLength || $prefixLength < 0 || $prefixLength > $ipLength * 8) {
            return false;
        }

        $fullBytes = intdiv($prefixLength, 8);
        $remainingBits = $prefixLength % 8;

        if ($fullBytes > 0 && substr($packedIp, 0, $fullBytes) !== substr($packedSubnet, 0, $fullBytes)) {
            return false;
        }

        if ($remainingBits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;

        return (ord($packedIp[$fullBytes]) & $mask) === (ord($packedSubnet[$fullBytes]) & $mask);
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
            if (preg_match_all('/https?:\/\/(?:\[[^\s<>"\'\]]+\][^\s<>"\'\]]*|[^\s<>"\'\]]+)/i', $groundedContext, $matches) > 0) {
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
