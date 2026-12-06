<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\Cookie;

use Musikhood\AuthClient\Cookie\AuthCookieFactory;
use Musikhood\AuthClient\Dto\TokenPair;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

final class AuthCookieFactoryTrustedDeviceTest extends TestCase
{
    public function testDeviceTokenGetsLongLivedHttpOnlyCookie(): void
    {
        $response = new Response();
        $this->factory()->applyTokens($response, new TokenPair('jwt', 'rt', new \DateTimeImmutable('+30 days'), str_repeat('d', 43)));

        $device = $this->cookie($response, AuthCookieFactory::TRUSTED_DEVICE_COOKIE);
        self::assertNotNull($device);
        self::assertSame(str_repeat('d', 43), $device->getValue());
        self::assertTrue($device->isHttpOnly());
        self::assertTrue($device->isSecure());
        self::assertGreaterThan(time() + 29 * 86400, $device->getExpiresTime());
    }

    public function testNoDeviceTokenNoCookieAndLogoutKeepsIt(): void
    {
        $response = new Response();
        $this->factory()->applyTokens($response, new TokenPair('jwt', 'rt', new \DateTimeImmutable('+30 days')));
        self::assertNull($this->cookie($response, AuthCookieFactory::TRUSTED_DEVICE_COOKIE));

        // The device cookie belongs to the device, not the session — logout does not clear it.
        $logout = new Response();
        $this->factory()->clear($logout);
        self::assertNull($this->cookie($logout, AuthCookieFactory::TRUSTED_DEVICE_COOKIE));
    }

    private function factory(): AuthCookieFactory
    {
        return new AuthCookieFactory('BEARER', 'refresh_token', '/', null, true, true, 'lax');
    }

    private function cookie(Response $response, string $name): ?Cookie
    {
        foreach ($response->headers->getCookies() as $cookie) {
            if ($cookie->getName() === $name) {
                return $cookie;
            }
        }

        return null;
    }
}
