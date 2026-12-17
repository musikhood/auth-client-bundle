<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Exception;

/**
 * Auth server refused a login because of the panel's Cloudflare Turnstile (the password was not
 * checked):
 *   - 403 `turnstile_failed` — token missing / rejected / for another hostname or action;
 *     the user should solve the widget again;
 *   - 503 `turnstile_unavailable` — Cloudflare siteverify did not answer (fail-closed);
 *     try again later.
 */
final class AuthBackendTurnstileException extends AuthBackendException
{
    public function __construct(
        string $message,
        public readonly bool $unavailable = false,
    ) {
        parent::__construct($message);
    }
}
