<?php

declare(strict_types=1);

namespace FormSpamChecker\Waf\Rules;

use FormSpamChecker\Support\Patterns;
use FormSpamChecker\Waf\AbstractRule;
use FormSpamChecker\Waf\WafFinding;
use FormSpamChecker\Waf\WafRequest;
use Override;

/**
 * Cross-site-scripting signatures in the URI, query, fields, cookies and body.
 *
 * A `<script>` tag or a `javascript:` URI in a request parameter is an attack,
 * not a message, so the default finding is hard. The values are scanned in
 * their decoded variants (URL-decoded, HTML-entity-decoded, JSON-extracted),
 * so encoded payloads are detected; soft entity heuristics belong to the
 * (non-blocking) form checks.
 */
final class XssRule extends AbstractRule
{
    protected const int DEFAULT_SEVERITY = 90;

    protected const bool DEFAULT_HARD = true;

    #[Override]
    public function name(): string
    {
        return 'xss';
    }

    #[Override]
    protected function defaultEnabled(): bool
    {
        return true;
    }

    #[Override]
    protected function check(WafRequest $request): ?WafFinding
    {
        $patterns = $this->patternList('patterns', Patterns::xssStrongPatterns());

        if ($patterns === []) {
            return null;
        }

        foreach ($this->requestValues($request) as $location => $text) {
            if ($this->isAllowlisted($text)) {
                continue;
            }

            $hit = $this->firstMatch($patterns, $text);
            if ($hit === null) {
                continue;
            }

            return $this->finding('XSS signature detected', $location, $hit);
        }

        return null;
    }
}
