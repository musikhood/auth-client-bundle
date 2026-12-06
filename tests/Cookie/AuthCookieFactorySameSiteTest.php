<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\Cookie;

use Musikhood\AuthClient\Cookie\AuthCookieFactory;
use PHPUnit\Framework\TestCase;

final class AuthCookieFactorySameSiteTest extends TestCase
{
    public function testValuesAreNormalised(): void
    {
        self::assertSame('lax', (new AuthCookieFactory('BEARER', 'refresh_token', '/', null, true, true, ' Lax '))->sameSite());
    }

    public function testInvalidValueFailsAtBoot(): void
    {
        // A typo in an env value must not silently drop the SameSite attribute.
        $this->expectException(\InvalidArgumentException::class);
        new AuthCookieFactory('BEARER', 'refresh_token', '/', null, true, true, 'nonee');
    }
}
