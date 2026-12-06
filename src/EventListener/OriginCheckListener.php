<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\EventListener;

use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * CSRF defence (audit M6, 2026-12): a state-changing request (POST/PUT/PATCH/DELETE) that
 * carries the session cookies must come from an allowed Origin — the backend's own origin or
 * one matching `origin_check.allowed_origin_pattern` (default: env CORS_ALLOW_ORIGIN).
 *
 * The session cookies may live on the whole parent domain with SameSite=Lax, so for the
 * browser every subdomain is "same site": a script on any other subdomain could otherwise
 * send a request here with the user's cookies.
 *
 *   - only requests WITH a session cookie — Bearer header, X-Api-Token, webhooks and
 *     server-to-server calls are never affected;
 *   - no Origin header → allowed (non-browser client); `Origin: null` → refused;
 *   - refused: 403 `{error, code: "origin_not_allowed"}`, log `auth_client.origin_not_allowed`.
 */
#[AsEventListener(event: KernelEvents::REQUEST, priority: 20)]
final readonly class OriginCheckListener
{
    public const MESSAGE = 'Niedozwolone źródło żądania.';
    public const CODE = 'origin_not_allowed';

    private const STATE_CHANGING = ['POST', 'PUT', 'PATCH', 'DELETE'];

    public function __construct(
        private LoggerInterface $logger,
        private bool $originCheckEnabled,
        private ?string $allowedOriginPattern,
        private string $accessCookieName,
        private string $refreshCookieName,
        private string $apiTokenHeader,
    ) {}

    public function __invoke(RequestEvent $event): void
    {
        if (!$this->originCheckEnabled || !$event->isMainRequest()) {
            return;
        }
        $request = $event->getRequest();
        if (!$this->isChecked($request)) {
            return;
        }

        $origin = $request->headers->get('Origin');
        if ($origin === null || $origin === '' || $this->isAllowed($origin, $request)) {
            return;
        }

        $this->logger->warning('auth_client.origin_not_allowed', [
            'origin' => $origin,
            'method' => $request->getMethod(),
            'path' => $request->getPathInfo(),
        ]);

        $event->setResponse(new JsonResponse(
            ['error' => self::MESSAGE, 'code' => self::CODE],
            Response::HTTP_FORBIDDEN,
        ));
    }

    private function isChecked(Request $request): bool
    {
        if (!in_array($request->getMethod(), self::STATE_CHANGING, true)
            || $request->headers->has($this->apiTokenHeader)) {
            return false;
        }

        return $request->cookies->has($this->accessCookieName) || $request->cookies->has($this->refreshCookieName);
    }

    private function isAllowed(string $origin, Request $request): bool
    {
        if ($origin === 'null') {
            return false;
        }
        if (strcasecmp($origin, $request->getSchemeAndHttpHost()) === 0) {
            return true;
        }
        $pattern = trim((string) $this->allowedOriginPattern);

        // Same matching as nelmio_cors with origin_regex: true.
        return $pattern !== '' && @preg_match('{' . $pattern . '}i', $origin) === 1;
    }
}
