<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Http;

/**
 * @internal 404 of an optional auth server endpoint (older server) — caught inside AuthBackendClient.
 */
final class AuthBackendNotFoundSignal extends \RuntimeException
{
}
