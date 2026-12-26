<?php

declare(strict_types=1);

/**
 * Same guard, installed globally through PHP's auto_prepend_file for sites
 * where editing every handler is impractical.
 *
 * Only sites whose config/sites/<host>.php has `'auto' => true` and matching
 * `match` patterns are checked; everything else passes through untouched.
 * `skip` patterns protect admin panels and authenticated areas.
 *
 * The WAF layer runs first when `waf.enabled` is set, independently of the
 * legacy `auto` flag: a site can protect every request with the firewall and
 * keep the form pipeline limited to its form endpoints.
 */

require_once dirname(__DIR__) . '/autoload.php';

(static function (): void {
    try {
        $waf = FormSpamChecker\Integration\WafGuard::boot();

        if ($waf->enabled()) {
            $waf->run();
        }
    } catch (\Throwable $exception) {
        error_log('[waf] bootstrap failed (fail open): ' . $exception->getMessage());
    }

    try {
        $guard = FormSpamChecker\Integration\FormGuard::boot();

        if ($guard->config()->bool('auto', false)) {
            $guard->run();
        }
    } catch (\Throwable $exception) {
        error_log('[spam-guard] bootstrap failed (fail open): ' . $exception->getMessage());
    }
})();
