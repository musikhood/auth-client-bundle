<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\EventListener;

use Musikhood\AuthClient\Contract\PanelUserInterface;
use Musikhood\AuthClient\Contract\PanelUserRepositoryInterface;
use Musikhood\AuthClient\EventListener\AuthValidationListener;
use Musikhood\AuthClient\Http\AuthBackendClient;
use Musikhood\AuthClient\Jwt\JwtClaims;
use Musikhood\AuthClient\Security\JwtCookieAuthenticator;
use Musikhood\AuthClient\Security\UserMirrorSyncer;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Ramsey\Uuid\Uuid;
use Ramsey\Uuid\UuidInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Make-or-break Fazy 2: introspekcja per-request mapuje 403 (brak dostępu do
 * panelu) na AccessDeniedHttpException (→ 403 do frontu, bez czyszczenia/refresh),
 * 401 (sesja martwa) na UnauthorizedHttpException, a 5xx/transport fail-CLOSED
 * 503 `auth_unavailable` (audyt S2 — bez wylogowania, ale bez wpuszczania na starych rolach).
 */
final class AuthValidationListenerTest extends TestCase
{
    public function testForbiddenIntrospectionThrowsAccessDenied403(): void
    {
        $event = $this->dispatch(new MockResponse(
            (string) json_encode(['error' => 'Brak dostępu do tego panelu.']),
            ['http_code' => 403],
        ));

        $this->expectException(AccessDeniedHttpException::class);
        ($event)();
    }

    public function testUnauthorizedIntrospectionThrowsUnauthorized401(): void
    {
        $event = $this->dispatch(new MockResponse('', ['http_code' => 401]));

        $this->expectException(UnauthorizedHttpException::class);
        ($event)();
    }

    public function testServerErrorFailsClosedWith503(): void
    {
        // 5xx = awaria mastera → 503 auth_unavailable (nie 401: front nie kasuje sesji).
        [$run, $event] = $this->dispatchWithEvent(new MockResponse('', ['http_code' => 503]));
        $run();
        $this->assertUnavailable($event);
    }

    public function testTransportErrorFailsClosedWith503(): void
    {
        [$run, $event] = $this->dispatchWithEvent(new MockResponse('', ['error' => 'Connection timed out']));
        $run();
        $this->assertUnavailable($event);
    }

    public function testOpenCircuitAnswers503WithoutCallingAuthServer(): void
    {
        $cache = new ArrayAdapter();
        $open = $cache->getItem('auth_client_cb_open_until');
        $open->set(time() + 60);
        $cache->save($open);

        // Brak odpowiedzi w MockHttpClient — wywołanie introspekcji wywaliłoby test.
        [$run, $event] = $this->dispatchWithEvent(null, cache: $cache);
        $run();
        $this->assertUnavailable($event);
    }

    private function assertUnavailable(ControllerEvent $event): void
    {
        $response = ($event->getController())();
        self::assertInstanceOf(JsonResponse::class, $response);
        self::assertSame(503, $response->getStatusCode());
        self::assertSame('auth_unavailable', json_decode((string) $response->getContent(), true)['code'] ?? null);
        self::assertNotNull($response->headers->get('Retry-After'));
    }

    public function testSuccessfulIntrospectionDoesNotThrowAndSyncs(): void
    {
        $userId = Uuid::uuid4();
        $payload = [
            'id' => $userId->toString(),
            'email' => 'jan@example.com',
            'displayName' => 'Jan',
            'roles' => ['ROLE_USER'],
            'panelId' => Uuid::uuid4()->toString(),
            'panelName' => 'panel',
            'panelRoles' => ['EDIT'],
            'disabled' => false,
        ];

        $run = $this->dispatch(
            new MockResponse((string) json_encode($payload), ['http_code' => 200]),
            $userId,
        );
        ($run)();
        self::assertTrue(true);
    }

    /**
     * Buduje listener z realnym AuthBackendClient (MockHttpClient) i zwraca
     * callable odpalający __invoke na świeżym ControllerEvent. Zwracamy callable
     * (nie wywołujemy od razu), żeby expectException objął tylko wywołanie.
     */
    public function testMfaStepUpRespondsWith403CodeWithoutException(): void
    {
        [$run, $event] = $this->dispatchWithEvent(new MockResponse(
            (string) json_encode(['error' => 'Wymagana weryfikacja', 'code' => 'mfa_step_up']),
            ['http_code' => 403],
        ));
        $run();

        $response = ($event->getController())();
        self::assertInstanceOf(\Symfony\Component\HttpFoundation\JsonResponse::class, $response);
        self::assertSame(403, $response->getStatusCode());
        self::assertSame(['error' => 'Wymagana weryfikacja', 'code' => 'mfa_step_up'], json_decode((string) $response->getContent(), true));
        self::assertSame([], $response->headers->getCookies());
    }

    public function testMfaEnrollmentRespondsWithCodeOnly(): void
    {
        [$run, $event] = $this->dispatchWithEvent(new MockResponse(
            (string) json_encode(['error' => 'Skonfiguruj', 'code' => 'mfa_enrollment_required']),
            ['http_code' => 403],
        ));
        $run();

        $body = json_decode((string) ($event->getController())()->getContent(), true);
        self::assertSame(['error' => 'Skonfiguruj', 'code' => 'mfa_enrollment_required'], $body);
    }

    public function testMfaEndpointsSkipIntrospection(): void
    {
        // Brak odpowiedzi w MockHttpClient — gdyby listener zawołał introspekcję, test by padł.
        [$run] = $this->dispatchWithEvent(null, path: '/api/session/mfa');
        $run();
        $this->addToAssertionCount(1);
    }

    private function dispatch(MockResponse $introspectResponse, ?UuidInterface $userId = null): callable
    {
        return $this->dispatchWithEvent($introspectResponse, $userId)[0];
    }

    /**
     * @return array{0: callable, 1: ControllerEvent}
     */
    private function dispatchWithEvent(?MockResponse $introspectResponse, ?UuidInterface $userId = null, string $path = '/api/products', ?ArrayAdapter $cache = null): array
    {
        $userId ??= Uuid::uuid4();

        $http = new MockHttpClient(null !== $introspectResponse ? [$introspectResponse] : []);
        $backendClient = new AuthBackendClient(
            $http,
            new NullLogger(),
            'https://auth.example',
            'cid',
            'csecret',
            5.0,
            10.0,
        );

        $userRepo = $this->createMock(PanelUserRepositoryInterface::class);
        $userRepo->method('findById')->willReturn($this->createMock(PanelUserInterface::class));
        $syncer = new UserMirrorSyncer($userRepo);

        $listener = new AuthValidationListener(
            $backendClient,
            $syncer,
            $cache ?? new ArrayAdapter(), // pusty cache → zawsze odpala introspekcję
            new NullLogger(),
            30,   // validationCacheTtl
            5,    // circuitBreakerFailureThreshold
            60,   // circuitBreakerOpenSeconds
        );

        $claims = new JwtClaims(
            userId: $userId,
            email: 'jan@example.com',
            displayName: 'Jan',
            panelId: null,
            panelName: null,
            panelRoles: [],
            issuedAt: new \DateTimeImmutable(),
            expiresAt: new \DateTimeImmutable('+15 minutes'),
            tokenVersion: 1,
        );

        $request = Request::create($path);
        $request->attributes->set(JwtCookieAuthenticator::ATTR_ACCESS_TOKEN, 'jwt-access');
        $request->attributes->set(JwtCookieAuthenticator::ATTR_CLAIMS, $claims);

        $event = new ControllerEvent(
            $this->createMock(HttpKernelInterface::class),
            static fn () => null,
            $request,
            HttpKernelInterface::MAIN_REQUEST,
        );

        return [static fn () => $listener($event), $event];
    }
}
