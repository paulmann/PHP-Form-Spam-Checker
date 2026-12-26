<?php

declare(strict_types=1);

namespace FormSpamChecker\Waf\Rules;

use FormSpamChecker\Support\Patterns;
use FormSpamChecker\Waf\AbstractRule;
use FormSpamChecker\Waf\WafFinding;
use FormSpamChecker\Waf\WafRequest;
use Override;

/**
 * SQL-injection signatures in the URI, query, fields, cookies and text body.
 *
 * High-precision signatures are used by default: this rule runs before the
 * request reaches the application. The patterns are still tuned for the
 * request line and structured parameters; free-text fields and bodies can
 * contain phrases like "delete from the list", so review the rule log or set
 * `hard => false` / an `allowlist` before enabling blocking mode. The weaker
 * heuristics of {@see \FormSpamChecker\Check\SqlInjectionCheck} are
 * intentionally absent; a site that wants them can add them through
 * `waf.rules.sql_injection.extra_patterns`.
 */
final class SqlInjectionRule extends AbstractRule
{
    protected const int DEFAULT_SEVERITY = 90;

    protected const bool DEFAULT_HARD = true;

    #[Override]
    public function name(): string
    {
        return 'sql_injection';
    }

    #[Override]
    protected function defaultEnabled(): bool
    {
        return true;
    }

    #[Override]
    protected function check(WafRequest $request): ?WafFinding
    {
        $patterns = $this->patternList('patterns', Patterns::sqlStrongPatterns());

        if ($patterns === []) {
            return null;
        }

        foreach ($this->requestValues($request) as $location => $text) {
            if ($this->isAllowlisted($text)) {
                continue;
            }

            $allowlisted = false;
            foreach ($this->decodedVariants($text) as $variant) {
                if ($variant !== $text && $this->isAllowlisted($variant)) {
                    $allowlisted = true;
                    break;
                }
            }

            if ($allowlisted) {
                continue;
            }

            $hit = $this->firstMatch($patterns, $text);
            if ($hit === null) {
                continue;
            }

            return $this->finding('SQL-injection signature detected', $location, $hit);
        }

        return null;
    }
}
