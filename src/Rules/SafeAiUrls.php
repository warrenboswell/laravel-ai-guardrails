<?php

declare(strict_types=1);

namespace WarrenBoswell\LaravelAiGuardrails\Rules;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use WarrenBoswell\LaravelAiGuardrails\Guards\UrlGuard;

readonly class SafeAiUrls implements ValidationRule
{
    /**
     * @param  list<string>|null  $allowedDomains
     * @param  list<string>  $allowedUrls
     */
    public function __construct(
        private ?array $allowedDomains = null,
        private ?bool $blockMarkdownImages = null,
        private bool $allowSubdomains = true,
        private ?string $groundedContext = null,
        private array $allowedUrls = [],
        private bool $requireHttps = false,
        private ?UrlGuard $guard = null,
    ) {}

    /**
     * Validate that an AI-generated URL or Markdown/text payload contains no unsafe schemes, beacons, SSRF hosts, or unapproved domains.
     *
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     *
     * @throws BindingResolutionException
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value)) {
            $fail("The $attribute must be a string containing text or URLs.");

            return;
        }

        $result = $this->resolveGuard()->audit(
            text: $value,
            allowedDomains: $this->allowedDomains,
            blockMarkdownImages: $this->blockMarkdownImages,
            allowSubdomains: $this->allowSubdomains,
            groundedContext: $this->groundedContext,
            allowedUrls: $this->allowedUrls,
            requireHttps: $this->requireHttps,
        );

        if ($result->hasViolations()) {
            $reasons = array_map(
                static fn (array $item): string => sprintf('%s (%s)', $item['url'], $item['reason']),
                $result->blockedUrls,
            );
            $fail(sprintf('The %s contains unsafe or unapproved URL(s): %s.', $attribute, implode('; ', $reasons)));
        }
    }

    /**
     * @throws BindingResolutionException
     */
    private function resolveGuard(): UrlGuard
    {
        if ($this->guard !== null) {
            return $this->guard;
        }

        $container = Container::getInstance();

        if ($container->bound(UrlGuard::class)) {
            return $container->make(UrlGuard::class);
        }

        return new UrlGuard;
    }
}
