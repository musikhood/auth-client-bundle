<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\EventListener;

use Musikhood\AuthClient\EventListener\OriginCheckListener;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class OriginCheckListenerTest extends TestCase
{
    private const PATTERN = '^https://pim\.example\.com$';

    public function testAllowsPatternOrigin(): void
    {
        self::assertNull($this->dispatch('POST', ['BEARER' => 'x'], 'https://pim.example.com'));
    }

    public function testAllowsSameOrigin(): void
    {
        self::assertNull($this->dispatch('DELETE', ['refresh_token' => 'x'], 'https://api.example.com', pattern: null));
    }

    public function testRefusesForeignOrigin(): void
    {
        $response = $this->dispatch('POST', ['BEARER' => 'x'], 'https://shop.example.com');

        self::assertNotNull($response);
        self::assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        self::assertSame(['error' => OriginCheckListener::MESSAGE, 'code' => 'origin_not_allowed'], json_decode((string) $response->getContent(), true));
    }

    public function testRefusesNullOrigin(): void
    {
        self::assertSame(403, $this->dispatch('PATCH', ['BEARER' => 'x'], 'null')?->getStatusCode());
    }

    public function testEmptyPatternMeansSameOriginOnly(): void
    {
        self::assertSame(403, $this->dispatch('POST', ['BEARER' => 'x'], 'https://pim.example.com', pattern: '')?->getStatusCode());
    }

    public function testIgnoresMissingOrigin(): void
    {
        self::assertNull($this->dispatch('POST', ['BEARER' => 'x'], null));
    }

    public function testIgnoresRequestsWithoutSessionCookie(): void
    {
        self::assertNull($this->dispatch('POST', [], 'https://evil.example'));
    }

    public function testIgnoresApiTokenRequests(): void
    {
        self::assertNull($this->dispatch('POST', ['BEARER' => 'x'], 'https://evil.example', apiToken: true));
    }

    public function testIgnoresSafeMethods(): void
    {
        self::assertNull($this->dispatch('GET', ['BEARER' => 'x'], 'https://evil.example'));
    }

    public function testDisabled(): void
    {
        self::assertNull($this->dispatch('POST', ['BEARER' => 'x'], 'https://evil.example', enabled: false));
    }

    /**
     * @param array<string, string> $cookies
     */
    private function dispatch(
        string $method,
        array $cookies,
        ?string $origin,
        ?string $pattern = self::PATTERN,
        bool $apiToken = false,
        bool $enabled = true,
    ): ?Response {
        $request = Request::create('https://api.example.com/api/products', $method, [], $cookies);
        if ($origin !== null) {
            $request->headers->set('Origin', $origin);
        }
        if ($apiToken) {
            $request->headers->set('X-Api-Token', 'mhpat_test');
        }

        $listener = new OriginCheckListener(new NullLogger(), $enabled, $pattern, 'BEARER', 'refresh_token', 'X-Api-Token');
        $event = new RequestEvent($this->createMock(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $listener($event);

        return $event->getResponse();
    }
}
