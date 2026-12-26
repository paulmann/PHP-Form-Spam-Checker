<?php

declare(strict_types=1);

namespace FormSpamChecker\Check;

use FormSpamChecker\Config;
use FormSpamChecker\Data\CheckOutcome;
use FormSpamChecker\Data\CheckStatus;
use FormSpamChecker\Data\RequestData;
use FormSpamChecker\Exception\InvalidConfigException;
use FormSpamChecker\Token\FormToken;
use InvalidArgumentException;
use Override;

/**
 * Signed time trap: a token records when the form was rendered.
 *
 * A submission that arrives milliseconds after render is automated; a token
 * that does not verify was not issued by this server. A missing token is only
 * suspicious, because cached pages may legitimately miss it.
 */
final readonly class TimeTrapCheck implements SpamCheckInterface
{
    public function __construct(private Config $config) {}

    #[Override]
    public function name(): string
    {
        return 'time_trap';
    }

    /**
     * @throws InvalidArgumentException
     */
    #[Override]
    public function check(RequestData $data): CheckOutcome
    {
        if (!$this->config->bool('time_trap.enabled', false)) {
            return CheckOutcome::ham($this->name(), 'disabled');
        }

        $field = $this->config->string('time_trap.field', '_fs_ts');
        $token = $data->field($field);
        $spamScore = max(1, min(100, $this->config->int('time_trap.spam_score', 80)));
        $suspiciousScore = max(1, min(100, $this->config->int('time_trap.suspicious_score', 30)));

        if ($token === '') {
            if (!$this->config->bool('time_trap.require_token', true)) {
                return CheckOutcome::ham($this->name(), 'token not required');
            }

            return CheckOutcome::suspicious(
                $this->name(),
                $suspiciousScore,
                'time token missing',
                ['field' => $field],
            );
        }

        try {
            $formToken = new FormToken($this->config->secret());
        } catch (InvalidConfigException $exception) {
            return CheckOutcome::error($this->name(), 'time trap misconfigured: ' . $exception->getMessage());
        }

        $issuedAt = $formToken->verify($token, $data->formId);

        if ($issuedAt === null) {
            return new CheckOutcome(
                $this->name(),
                CheckStatus::SPAM,
                $spamScore,
                'forged or corrupted time token',
                ['field' => $field],
            );
        }

        $age = $data->timestamp() - $issuedAt;

        // Tolerate small clock drift between render and verify nodes
        // (same 5 s window used by Behavioral\JsChallenge).
        if ($age < -5) {
            return new CheckOutcome(
                $this->name(),
                CheckStatus::SPAM,
                $spamScore,
                'time token issued in the future',
                ['age' => $age],
            );
        }

        $age = max(0, $age);
        $minSeconds = max(0, $this->config->int('time_trap.min_seconds', 2));
        if ($age < $minSeconds) {
            return new CheckOutcome(
                $this->name(),
                CheckStatus::SPAM,
                $spamScore,
                \sprintf('form submitted after %d s, minimum is %d s', $age, $minSeconds),
                ['age' => $age, 'min' => $minSeconds],
            );
        }

        $maxSeconds = $this->config->int('time_trap.max_seconds', 604800);
        if ($age > $maxSeconds) {
            return CheckOutcome::suspicious(
                $this->name(),
                $suspiciousScore,
                \sprintf('time token is %d s old (max %d s), page was probably cached', $age, $maxSeconds),
                ['age' => $age, 'max' => $maxSeconds],
            );
        }

        return CheckOutcome::ham($this->name(), \sprintf('submitted %d s after render', $age));
    }
}
