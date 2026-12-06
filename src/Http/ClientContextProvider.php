<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Http;

use Musikhood\AuthClient\Cookie\AuthCookieFactory;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Dane przeglądarki end-usera, które bundle przekazuje do auth servera przy
 * wywołaniach `/api/auth/backend/*` (auth server ufa im wyłącznie po poprawnym
 * HTTP Basic panelu):
 *   - `X-Client-Ip`          — Request::getClientIp() konsumenta (honoruje jego trusted_proxies),
 *   - `X-Client-User-Agent`  — User-Agent przeglądarki,
 *   - `X-Device-Fp`          — hash fingerprintu z nagłówka przeglądarki (auth-client >= 2.2),
 * oraz `device` (komponenty fingerprintu) z body żądania przeglądarki.
 * Przy weryfikacji X-Api-Token ({@see forApiTokenIntrospection()}) zamiast fingerprintu idzie
 * `X-Client-Path` — ścieżka endpointu konsumenta (monitoring użycia tokenów na auth serverze).
 * Brak bieżącego requestu (CLI) → brak nagłówków (zachowanie jak w 0.6).
 */
final readonly class ClientContextProvider
{
    public const HEADER_DEVICE_FP = 'X-Device-Fp';
    public const HEADER_CLIENT_PATH = 'X-Client-Path';
    private const MAX_PATH_LENGTH = 512;

    public function __construct(
        private RequestStack $requestStack,
    ) {}

    /**
     * @return array<string, string>
     */
    public function forwardedHeaders(): array
    {
        $request = $this->requestStack->getMainRequest();
        if (!$request instanceof Request) {
            return [];
        }

        $headers = [];
        $ip = $request->getClientIp();
        if (null !== $ip && '' !== $ip) {
            $headers['X-Client-Ip'] = $ip;
        }
        $ua = $request->headers->get('User-Agent');
        if (null !== $ua && '' !== $ua) {
            $headers['X-Client-User-Agent'] = mb_substr($ua, 0, 512);
        }
        $fp = $this->deviceFpHeader();
        if (null !== $fp) {
            $headers[self::HEADER_DEVICE_FP] = $fp;
        }

        return $headers;
    }

    /**
     * Headers for the X-Api-Token introspection: the machine client's IP and User-Agent
     * plus the path it called (no device fingerprint — machine clients have none).
     * Used by the auth server for token usage monitoring only, never for the decision.
     *
     * @return array<string, string>
     */
    public function forApiTokenIntrospection(): array
    {
        $request = $this->requestStack->getMainRequest();
        if (!$request instanceof Request) {
            return [];
        }

        $headers = [];
        $ip = $request->getClientIp();
        if (null !== $ip && '' !== $ip) {
            $headers['X-Client-Ip'] = $ip;
        }
        $ua = $request->headers->get('User-Agent');
        if (null !== $ua && '' !== $ua) {
            $headers['X-Client-User-Agent'] = mb_substr($ua, 0, 512);
        }
        $path = $request->getPathInfo();
        if ('' !== $path) {
            $headers[self::HEADER_CLIENT_PATH] = mb_substr($path, 0, self::MAX_PATH_LENGTH);
        }

        return $headers;
    }

    public function deviceFpHeader(): ?string
    {
        $value = $this->requestStack->getMainRequest()?->headers->get(self::HEADER_DEVICE_FP);
        if (null === $value) {
            return null;
        }
        $value = strtolower(trim($value));

        return 1 === preg_match('/^[a-f0-9]{64}$/', $value) ? $value : null;
    }

    /**
     * Token „zapamiętanego urządzenia” z ciasteczka `trusted_device` przeglądarki albo null.
     */
    public function trustedDeviceToken(): ?string
    {
        $value = $this->requestStack->getMainRequest()?->cookies->get(AuthCookieFactory::TRUSTED_DEVICE_COOKIE);

        return is_string($value) && self::isWellFormedDeviceToken($value) ? $value : null;
    }

    public static function isWellFormedDeviceToken(string $token): bool
    {
        return 1 === preg_match('/^[A-Za-z0-9_-]{43}$/', $token);
    }

    /**
     * `device` z JSON body przeglądarki (login / refresh / 2FA) albo null.
     *
     * @return array<string, mixed>|null
     */
    public function deviceFromBody(): ?array
    {
        $request = $this->requestStack->getMainRequest();
        if (!$request instanceof Request) {
            return null;
        }

        $content = $request->getContent();
        if ('' === $content) {
            return null;
        }

        try {
            $decoded = json_decode($content, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        $device = is_array($decoded) ? ($decoded['device'] ?? null) : null;
        if (!is_array($device) || [] === $device) {
            return null;
        }

        /** @var array<string, mixed> $device */
        return $device;
    }
}
