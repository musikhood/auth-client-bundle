<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Controller;

use Musikhood\AuthClient\Exception\AuthBackendException;
use Musikhood\AuthClient\Http\AuthBackendClient;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Turnstile (0.8.9): ustawienia widgetu Cloudflare Turnstile tego panelu dla strony logowania
 * (`{enabled, siteKey?, action?}` — tylko wartości publiczne). Pobierane z auth servera przez
 * HTTP Basic panelu; auth-client renderuje widget, gdy `enabled`, i wysyła jego token jako
 * `turnstile_token` w POST /api/login.
 *
 * Fail-open TYLKO dla tego odczytu (0.8.10): błąd auth servera / proxy (np. ścieżka jeszcze nie
 * dopuszczona w WAF) = `{enabled: false}` — strona logowania działa bez widgetu. Zabezpieczenie jest
 * po stronie auth servera: gdy Turnstile panelu jest włączony, login bez tokenu dostaje 403
 * `turnstile_failed`, więc brak widgetu nigdy nie otwiera logowania.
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
            $this->logger->warning('AuthBackend turnstile config unavailable — login page without the widget', ['error' => $e->getMessage()]);
            $config = ['enabled' => false];
        }

        $response = new JsonResponse($config);
        // Mode can change any time in the auth admin panel — no caching anywhere on the way.
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
