<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\Http;

use Musikhood\AuthClient\Exception\AuthBackendException;
use Musikhood\AuthClient\Exception\AuthBackendForbiddenException;
use Musikhood\AuthClient\Exception\AuthBackendUnauthorizedException;
use Musikhood\AuthClient\Http\AuthBackendClient;
use Musikhood\AuthClient\Http\ClientContextProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Ramsey\Uuid\Uuid;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class AuthBackendClientApiTokenTest extends TestCase
{
    public function testIntrospectValidTokenReturnsUserData(): void
    {
        $panelId = Uuid::uuid4()->toString();
        $payload = [
            'id' => Uuid::uuid4()->toString(),
            'email' => 'u@example.com',
            'displayName' => 'Jan',
            'roles' => ['ROLE_ADMIN'],
            'panelId' => $panelId,
            'panelName' => 'editor-prod',
            'panelRoles' => ['PUBLISH', 'EDIT'],
            'disabled' => false,
        ];
        $http = new MockHttpClient([new MockResponse((string) json_encode($payload), ['http_code' => 200])]);

        $data = $this->client($http)->introspectApiToken('mhpat_good');

        self::assertNotNull($data);
        self::assertSame('u@example.com', $data->email);
        self::assertSame($panelId, $data->panelId?->toString());
        self::assertSame(['PUBLISH', 'EDIT'], $data->panelRoles);
        self::assertFalse($data->disabled);
    }

    public function testIntrospectUnauthorizedReturnsNull(): void
    {
        $http = new MockHttpClient([new MockResponse('', ['http_code' => 401])]);

        self::assertNull($this->client($http)->introspectApiToken('mhpat_bad'));
    }

    public function testIntrospectServerErrorThrows(): void
    {
        $http = new MockHttpClient([new MockResponse('', ['http_code' => 502])]);

        $this->expectException(AuthBackendException::class);
        $this->client($http)->introspectApiToken('mhpat_x');
    }

    public function testIntrospectSendsBasicAuthAndTokenHeader(): void
    {
        $captured = null;
        $http = new MockHttpClient(function (string $method, string $url, array $options) use (&$captured): MockResponse {
            $captured = ['method' => $method, 'url' => $url, 'options' => $options];

            return new MockResponse((string) json_encode([
                'id' => Uuid::uuid4()->toString(),
                'email' => 'u@example.com',
                'roles' => [],
                'panelId' => Uuid::uuid4()->toString(),
            ]), ['http_code' => 200]);
        });

        $this->client($http)->introspectApiToken('mhpat_secret');

        self::assertNotNull($captured);
        self::assertSame('POST', $captured['method']);
        self::assertStringEndsWith('/api/auth/backend/api-token/verify', $captured['url']);
        self::assertContains('X-Api-Token: mhpat_secret', $captured['options']['headers']);
        self::assertContains('Authorization: Basic ' . base64_encode('cid:csecret'), $captured['options']['headers']);
    }

    public function testIntrospectForwardsMachineClientContext(): void
    {
        $request = Request::create('/api/v1/products/123', 'GET', server: [
            'REMOTE_ADDR' => '203.0.113.7',
            'HTTP_USER_AGENT' => 'example-sync/1.0',
            'HTTP_X_DEVICE_FP' => str_repeat('a', 64),
        ]);
        $stack = new RequestStack();
        $stack->push($request);

        $headers = $this->capturedIntrospectionHeaders(new ClientContextProvider($stack));

        self::assertContains('X-Api-Token: mhpat_secret', $headers);
        self::assertContains('X-Client-Ip: 203.0.113.7', $headers);
        self::assertContains('X-Client-User-Agent: example-sync/1.0', $headers);
        self::assertContains('X-Client-Path: /api/v1/products/123', $headers);
        // Machine clients have no device fingerprint — never forwarded on the token check.
        self::assertSame([], array_values(array_filter($headers, static fn (string $h): bool => str_starts_with($h, 'X-Device-Fp'))));
    }

    public function testIntrospectWithoutRequestSendsOnlyTheToken(): void
    {
        // CLI / worker: no current request → same headers as before 0.7.1.
        $headers = $this->capturedIntrospectionHeaders(new ClientContextProvider(new RequestStack()));

        self::assertContains('X-Api-Token: mhpat_secret', $headers);
        self::assertSame([], array_values(array_filter($headers, static fn (string $h): bool => str_starts_with($h, 'X-Client-'))));
    }

    public function testIntrospectionPathIsTruncated(): void
    {
        $stack = new RequestStack();
        $stack->push(Request::create('/' . str_repeat('p', 2000), 'GET'));

        $headers = $this->capturedIntrospectionHeaders(new ClientContextProvider($stack));
        $path = array_values(array_filter($headers, static fn (string $h): bool => str_starts_with($h, 'X-Client-Path: ')));

        self::assertCount(1, $path);
        self::assertSame(512, mb_strlen(substr($path[0], strlen('X-Client-Path: '))));
    }

    public function testIntrospectJwtValidReturnsUserData(): void
    {
        $panelId = Uuid::uuid4()->toString();
        $payload = [
            'id' => Uuid::uuid4()->toString(),
            'email' => 'u@example.com',
            'displayName' => 'Jan',
            'roles' => ['ROLE_ADMIN'],
            'panelId' => $panelId,
            'panelName' => 'panel',
            'panelRoles' => ['PUBLISH'],
            'disabled' => false,
        ];
        $http = new MockHttpClient([new MockResponse((string) json_encode($payload), ['http_code' => 200])]);

        $data = $this->client($http)->introspectJwt('jwt-good');

        self::assertSame('u@example.com', $data->email);
        self::assertSame($panelId, $data->panelId?->toString());
        self::assertSame(['PUBLISH'], $data->panelRoles);
    }

    public function testIntrospectJwtUnauthorizedThrowsUnauthorized(): void
    {
        // 401 = sesja martwa → AuthBackendUnauthorizedException (NIE połykamy na null).
        $http = new MockHttpClient([new MockResponse('', ['http_code' => 401])]);

        $this->expectException(AuthBackendUnauthorizedException::class);
        $this->client($http)->introspectJwt('jwt-dead');
    }

    public function testIntrospectJwtForbiddenThrowsForbidden(): void
    {
        // KLUCZOWE: 403 = brak dostępu do panelu → AuthBackendForbiddenException,
        // z komunikatem z body (front go pokaże). NIE jest połykane jak 401.
        $http = new MockHttpClient([
            new MockResponse((string) json_encode(['error' => 'Brak dostępu do tego panelu.']), ['http_code' => 403]),
        ]);

        try {
            $this->client($http)->introspectJwt('jwt-no-access');
            self::fail('Powinien rzucić AuthBackendForbiddenException');
        } catch (AuthBackendForbiddenException $e) {
            self::assertSame('Brak dostępu do tego panelu.', $e->getMessage());
        }
    }

    public function testIntrospectJwtServerErrorThrowsBackend(): void
    {
        $http = new MockHttpClient([new MockResponse('', ['http_code' => 503])]);

        $this->expectException(AuthBackendException::class);
        $this->client($http)->introspectJwt('jwt-x');
    }

    public function testIntrospectJwtSendsBasicAuthAndTokenInBody(): void
    {
        $captured = null;
        $http = new MockHttpClient(function (string $method, string $url, array $options) use (&$captured): MockResponse {
            $captured = ['method' => $method, 'url' => $url, 'options' => $options];

            return new MockResponse((string) json_encode([
                'id' => Uuid::uuid4()->toString(),
                'email' => 'u@example.com',
                'roles' => [],
            ]), ['http_code' => 200]);
        });

        $this->client($http)->introspectJwt('jwt-secret');

        self::assertNotNull($captured);
        self::assertSame('POST', $captured['method']);
        self::assertStringEndsWith('/api/auth/backend/introspect', $captured['url']);
        self::assertContains('Authorization: Basic ' . base64_encode('cid:csecret'), $captured['options']['headers']);
        self::assertStringContainsString('jwt-secret', $captured['options']['body']);
    }

    /**
     * @return list<string>
     */
    private function capturedIntrospectionHeaders(ClientContextProvider $context): array
    {
        $captured = [];
        $http = new MockHttpClient(function (string $method, string $url, array $options) use (&$captured): MockResponse {
            $captured = $options['headers'];

            return new MockResponse((string) json_encode([
                'id' => Uuid::uuid4()->toString(),
                'email' => 'u@example.com',
                'roles' => [],
                'panelId' => Uuid::uuid4()->toString(),
            ]), ['http_code' => 200]);
        });

        $client = new AuthBackendClient($http, new NullLogger(), 'https://auth.example', 'cid', 'csecret', 5.0, 10.0, $context);
        $client->introspectApiToken('mhpat_secret');

        /** @var list<string> $captured */
        return $captured;
    }

    private function client(MockHttpClient $http): AuthBackendClient
    {
        return new AuthBackendClient(
            $http,
            new NullLogger(),
            'https://auth.example',
            'cid',
            'csecret',
            5.0,
            10.0,
        );
    }
}
