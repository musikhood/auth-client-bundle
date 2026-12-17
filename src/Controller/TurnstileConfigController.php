<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Controller;

use Musikhood\AuthClient\Exception\AuthBackendException;
use Musikhood\AuthClient\Http\AuthBackendClient;
use Musikhood\AuthClient\Http\AuthErrorResponse;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Turnstile (0.8.9): ustawienia widgetu Cloudflare Turnstile tego panelu dla strony logowania
 * (`{enabled, siteKey?, action?}` — tylko wartości publiczne). Pobierane z auth servera przez
 * HTTP Basic panelu; auth-client renderuje widget, gdy `enabled`, i wysyła jego token jako
 * `turnstile_token` w POST /api/login.
 *
 * Auth server nieosiągalny = 503 `auth_unavailable` (logowanie i tak by nie przeszło).
 */
class TurnstileConfigController extends AbstractController
{
    public function __construct(
        private readonly AuthBackendClient $authBackendClient,
        private readonly LoggerInterface $logger,
    ) {}

    #[Route('/api/login/turnstile', name: 'api_login_turnstile', methods: ['GET'])]
    public function __invoke(): JsonResponse
    {
        try {
            $config = $this->authBackendClient->turnstileConfig();
        } catch (AuthBackendException $e) {
            $this->logger->error('AuthBackend turnstile config failed', ['error' => $e->getMessage()]);

            return AuthErrorResponse::create('Usługa uwierzytelniania niedostępna.', AuthErrorResponse::CODE_AUTH_UNAVAILABLE, Response::HTTP_SERVICE_UNAVAILABLE);
        }

        $response = new JsonResponse($config);
        // Mode can change any time in the auth admin panel — no caching anywhere on the way.
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
