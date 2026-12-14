# Changelog

All notable changes to `warrenboswell/laravel-ai-guardrails` will be documented in this file.

## v1.2.0 - 2026-12-14

### New PII Detectors & Hybrid Self-Hosted NER Support
- **Checksum-Verified EU National ID Detectors (`PiiRedactionGuard::ALL_TYPES`)**: Added `de_steuer_id` (German Steuer-ID, ISO 7064 mod 11,10), `de_svnr` (German Sozialversicherungsnummer, weighted mod-10), and `fr_nir` (French NIR/INSEE, mod-97).
- **Pluggable Pass-2 Entity Detection (`PiiEntityDetector` Contract)**: Added `WarrenBoswell\LaravelAiGuardrails\Contracts\PiiEntityDetector` and optional Pass-2 unstructured PII redaction (names, street addresses, organizations, dates of birth) in `PiiRedactionGuard`, with optional `$entityLabels` forwarding on `AiGuardrails::redactPii()`. Runs 100% locally in pure PHP with zero network I/O when unconfigured.
- **Self-Hosted NER Client (`RemotePiiDetector`) & Auto-Wiring**: Added `RemotePiiDetector` (`POST /v1/detect`) with Bearer auth, configurable threshold/timeout, and `fail_closed` (default) / `fail_open` modes. Configured via `config('ai-guardrails.pii_service')` (`AI_GUARDRAILS_PII_SERVICE_*`) and auto-wired in `AiGuardrailsServiceProvider` (with container-bound `PiiEntityDetector` taking precedence).
- **Direct Remote Redaction Client (`RemoteRedactionClient`)**: Added a fail-closed HTTP client for calling a self-hosted `ai-guardrails-pii-server` directly via `POST /v1/redact` and `POST /v1/rehydrate`, supporting single-text `redact()`, multi-field `redactData()` with shared placeholder allocation, stateless AEAD `sealed` token maps, and tenant isolation.
- **Conformance Suite**: Added cross-language PII conformance fixtures (`tests/Fixtures/pii-conformance.json`) along with unit and feature test coverage for EU IDs, UTF-8 span alignment, `RemotePiiDetector`, `RemoteRedactionClient`, and container binding.

## v1.1.1 - 2026-12-08

### Documentation, Static Analysis & Code Quality
- **Documentation & Package Metadata**: Updated `README.md` with additional documentation links and currency corrections, and added funding metadata to `composer.json` and `.github/FUNDING.yml`.
- **Strict PSR-4 Test Fixtures**: Extracted `DemoOrderStatus` from `tests/Unit/NewGuardsTest.php` into `tests/Fixtures/DemoOrderStatus.php` (`WarrenBoswell\LaravelAiGuardrails\Tests\Fixtures`) for clean `composer dump-autoload -o --strict-psr` compliance.
- **IDE & Static Analysis Polish**: Improved `@method` PHPDoc compatibility on `Facades\AiGuardrails` for PhpStorm while maintaining PHPStan Level 8 compliance, widened `StateTransitionGuard` transition map key typing (`int|string`) to match PHP numeric-string array key coercion, cleaned up redundant regex escapes in `UrlGuard` and `PiiRedactionGuard`, and simplified internal control flow in `AiGuardrails`, `ArithmeticGuard`, `ConstrainedCatalogGuard`, and `NumberParser`.

## v1.1.0 - 2026-11-30

### New Guardrails & Ecosystem Features
- **`UrlGuard` & `UrlGuardResult`**: Audit and sanitize AI-generated Markdown, HTML, and tool-call URLs—blocking Markdown/HTML tracking pixels (`![beacon](...)`), dangerous schemes (`javascript:`, `data:`, `file:`), loopback/RFC1918/cloud-metadata SSRF targets (`169.254.169.254`, `127.0.0.1`, `[::1]`), unapproved domains, and hallucinated URLs absent from `groundedContext`.
- **`CitationGuard`, `CitationGuardResult` & `Collection::verifyAiCitations()` Macro**: Deterministically verify RAG and document-extraction citations (`source_id` + `quote`) against canonical source texts with smart-quote, dash, ellipsis, and whitespace normalization.
- **`StateTransitionGuard` & `StateTransitionResult`**: Enforce allowed workflow state transitions (supporting strings and PHP `BackedEnum` / `UnitEnum`) and numeric/enum action ceilings (`refund_amount <= paid_total`).
- **Self-Correction Runner (`AiGuardrails::retry()` & `RetryOutcome`)**: Provider-agnostic closure runner that pairs any AI client with any `RetryableGuardResult` for automatic self-correction loops.
- **New Laravel Validation Rules**: Added `NoUnredactedPii`, `SafeAiUrls`, and `VerifiedCitations` alongside `VerifiedArithmetic`.
- **Shared Contracts & Opt-In Events**: Added `GuardResult` and `RetryableGuardResult` contracts plus opt-in `PiiRedacted`, `GuardrailPassed`, and `GuardrailFailed` events (`AI_GUARDRAILS_DISPATCH_EVENTS=true`).

### Security, Correctness & DX Hardening (Non-Breaking)
- **`PromptBoundaryGuard`**: Fixed nested split-tag reconstruction (`</sand</sandbox_input>box_input>`), zero-width character evasion, and unclosed trailing tag fragments via iterative fixed-point stripping, and added `wrapWithNonce()` / `AiGuardrails::wrapUntrustedInputWithNonce()`.
- **`NumberParser`**: Added European decimal/thousands resolution (`1.258,80 €`, `125,50 EUR`), outer-currency accounting negatives (`$(120.50)`, `USD (1,200.00)`), Unicode minus/NBSP normalization, and expanded ISO-4217 currency support.
- **`ArithmeticGuard`**: Fixed `not_applicable` short-circuit so receipts with `line_items` + `total_amount` (without `subtotal`/`tax_amount`) are audited, added `shipping_amount` support, and aggregated multi-line discrepancies into `$audit->violations`.
- **`PiiRedactionGuard` & `PiiRedactionResult`**: Added Stripe underscore keys (`sk_live_`, `whsec_`), AWS STS (`ASIA`), GitLab/HuggingFace/SendGrid tokens, JWTs, PEM private keys, optional `iban` (ISO-13616 mod-97), `ssn`, `uk_ni` (`PiiRedactionGuard::ALL_TYPES`), custom regex patterns, placeholder collision prevention, recursive `rehydrateArray()`, and `__debugInfo()` stack-trace protection.
- **`CanonicalRecordGuard` & `ConstrainedCatalogGuard`**: Added Query Builder `stdClass` (`DB::table()->get()`) and `JsonSerializable` support via `RecordNormalizer`, caller-locked `hardFilters` on `ConstrainedCatalogGuard`, and explicit hallucinated SKU reporting in `CatalogGuardResult::toRetryPrompt()`.
- **Container DI, PHPStan & CI**: Bound all nine individual guards in `AiGuardrailsServiceProvider` with `config/ai-guardrails.php` defaults, added PHPStan Level 8 (`composer analyse`), and expanded GitHub Actions CI across Laravel 11, 12, and 13.

## v1.0.0 - 2026-11-24

- Initial release of `warrenboswell/laravel-ai-guardrails` for PHP 8.2+ and Laravel 11, 12, and 13.
- **`PromptBoundaryGuard`**: Strip spoofed opening, closing, and self-closing XML/HTML boundary tags before wrapping untrusted prompt inputs.
- **`PiiRedactionGuard`**: Mask outbound API keys, Luhn-verified payment card numbers, emails, phone numbers, and IPv4 addresses into reversible numbered placeholders (`[EMAIL_1]`, `[CREDIT_CARD_1]`) with `->rehydrate()` support.
- **`ArithmeticGuard` & `VerifiedArithmetic` Validation Rule**: Deterministically audit LLM-extracted invoice line-item multiplication (`quantity * unit_price == line_total`), line-item sums, discounts, tax, and grand totals.
- **`CanonicalRecordGuard` & `Collection::groundAiMatches()` Macro**: Re-hydrate AI-selected record IDs against canonical Eloquent `Collection`s or arrays while stripping hallucinated and duplicate IDs.
- **`RateCardQuoteGuard`**: Compute deterministic price ranges and SLA tiers from fixed PHP rate cards.
- **`ConstrainedCatalogGuard` & `Collection::enforceAiCatalog()` Macro**: Enforce hard budget ceilings, stock availability, required tags, and canonical catalog IDs on AI product recommendations.
- **Self-Correction Prompts (`->toRetryPrompt()`)**: Generate deterministic retry instructions from `ArithmeticAuditResult`, `CanonicalGroundResult`, and `CatalogGuardResult` when verification fails.
