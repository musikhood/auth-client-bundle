<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\Controller;

use Musikhood\AuthClient\Controller\LoginController;
use Musikhood\AuthClient\Controller\TurnstileConfigController;
use Musikhood\AuthClient\Http\AuthBackendClient;
use Musikhood\AuthClient\Routing\PublicRoutes;
use Musikhood\AuthClient\Security\AuthSessionIssuer;
use Musikhood\AuthClient\Tests\Support\JwtTestKit;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

/**
 * Turnstile (0.8.9): token from the login form goes to the auth server untouched, its
 * refusals reach the front with their code, widget settings are proxied for the login page.
 */
final class TurnstileTest extends TestCase
{
    private JwtTestKit $jwt;

    /** @var list<array{method: string, url: string, options: array<string, mixed>}> */
    private array $requests = [];

    protected function setUp(): void
    {
        $this->jwt = new JwtTestKit();
    }

    public function testLoginForwardsTurnstileToken(): void
    {
        $response = $this->login(['username' => 'a@b.pl', 'password' => 'pw', 'turnstile_token' => 'cf-token'], $this->tokens());

        self::assertSame(200, $response->getStatusCode());
        $sent = json_decode((string) $this->requests[0]['options']['body'], true);
        self::assertSame('cf-token', $sent['turnstile_token']);
    }

    public function testLoginWithoutTokenSendsNoField(): void
    {
        $this->login(['username' => 'a@b.pl', 'password' => 'pw'], $this->tokens());

        $sent = json_decode((string) $this->requests[0]['options']['body'], true);
        self::assertArrayNotHasKey('turnstile_token', $sent);
    }

    public function testTurnstileFailedIs403WithCode(): void
    {
        $response = $this->login(['username' => 'a@b.pl', 'password' => 'pw'], $this->json(403, ['error' => 'Weryfikacja nie powiodła się.', 'code' => 'turnstile_failed']));

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(['error' => 'Weryfikacja nie powiodła się.', 'code' => 'turnstile_failed'], $this->body($response));
        self::assertSame([], $response->headers->getCookies());
    }

    public function testTurnstileUnavailableIs503WithCodeAndRetryAfter(): void
    {
        $response = $this->login(['username' => 'a@b.pl', 'password' => 'pw'], $this->json(503, ['error' => 'Chwilowo niedostępna.', 'code' => 'turnstile_unavailable']));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('turnstile_unavailable', $this->body($response)['code']);
        self::assertSame('30', $response->headers->get('Retry-After'));
    }

    public function testOther503StaysGenericUnavailable(): void
    {
        $response = $this->login(['username' => 'a@b.pl', 'password' => 'pw'], $this->json(503, ['error' => 'down']));

        self::assertSame(503, $response->getStatusCode());
        self::assertArrayNotHasKey('code', $this->body($response));
    }

    public function testConfigEnabled(): void
    {
        $response = $this->config($this->json(200, ['enabled' => true, 'siteKey' => '1x00000000000000000000AA', 'action' => 'login-panel']));

        self::assertSame(['enabled' => true, 'siteKey' => '1x00000000000000000000AA', 'action' => 'login-panel'], $this->body($response));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('GET', $this->requests[0]['method']);
        self::assertStringEndsWith('/api/auth/backend/login/turnstile', $this->requests[0]['url']);
        self::assertContains('Authorization: Basic ' . base64_encode('cid:csecret'), $this->requests[0]['options']['headers']);
    }

    public function testConfigDisabledOrIncompleteOrOldServer(): void
    {
        self::assertSame(['enabled' => false], $this->body($this->config($this->json(200, ['enabled' => false]))));
        self::assertSame(['enabled' => false], $this->body($this->config($this->json(200, ['enabled' => true]))), 'no site key = cannot render');
        self::assertSame(['enabled' => false], $this->body($this->config($this->json(404, ['error' => 'not found']))), 'auth server without Turnstile');
    }

    public function testConfigReadFailureIsFailOpenWidgetOnly(): void
    {
        $controller = new TurnstileConfigController(
            new AuthBackendClient(new MockHttpClient(static fn () => throw new TransportException('down')), new NullLogger(), JwtTestKit::ISSUER, 'cid', 'csecret', 5.0, 10.0),
            new NullLogger(),
        );

        $response = $controller();
        // Only the widget settings: the auth server still refuses a login without a token.
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['enabled' => false], $this->body($response));
        self::assertSame(['enabled' => false], $this->body($this->config($this->json(403, ['error' => 'blocked by proxy']))));
    }

    public function testConfigRouteIsPublic(): void
    {
        self::assertTrue(PublicRoutes::isPublic('/api/login/turnstile'));
        self::assertSame(1, preg_match('#' . PublicRoutes::pattern() . '#', '/api/login/turnstile'));
    }

    /**
     * @param array<string, mixed> $body
     */
    private function login(array $body, MockResponse $backend): JsonResponse
    {
        $controller = new LoginController($this->backend($backend), new AuthSessionIssuer($this->jwt->validator, JwtTestKit::syncer($this), JwtTestKit::cookieFactory(), new NullLogger()), new NullLogger());

        return $controller(Request::create('/x', 'POST', server: ['CONTENT_TYPE' => 'application/json'], content: (string) json_encode($body)));
    }

    private function config(MockResponse $backend): JsonResponse
    {
        return (new TurnstileConfigController($this->backend($backend), new NullLogger()))();
    }

    private function backend(MockResponse $response): AuthBackendClient
    {
        $this->requests = [];
        $http = new MockHttpClient(function (string $method, string $url, array $options) use ($response): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return $response;
        });

        return new AuthBackendClient($http, new NullLogger(), JwtTestKit::ISSUER, 'cid', 'csecret', 5.0, 10.0);
    }

    private function tokens(): MockResponse
    {
        return $this->json(200, ['token' => $this->jwt->token(), 'refresh_token' => 'rt2', 'refresh_token_expiration' => time() + 3600]);
    }

    /**
     * @param array<string, mixed> $body
     */
    private function json(int $status, array $body): MockResponse
    {
        return new MockResponse((string) json_encode($body), ['http_code' => $status, 'response_headers' => ['Content-Type: application/json']]);
    }

    /**
     * @return array<string, mixed>
     */
    private function body(JsonResponse $response): array
    {
        /** @var array<string, mixed> */
        return json_decode((string) $response->getContent(), true);
    }
}
