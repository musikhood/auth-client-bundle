# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.10]

### Fixed

- `GET /api/login/turnstile` jest fail-open: błąd auth servera albo proxy przed nim (np. WAF, który nie dopuszcza
  jeszcze nowej ścieżki — 403 HTML) daje `{enabled: false}` zamiast 503. W 0.8.9 strona logowania z nowym
  auth-clientem nie dawała się wysłać, dopóki ścieżka była zablokowana. Bezpieczeństwo bez zmian: przy włączonym
  Turnstile auth server odrzuca login bez tokenu (403 `turnstile_failed`).

## [0.8.9]

### Security

- **Cloudflare Turnstile przy logowaniu** (2026-12). Auth server może wymagać Turnstile na logowaniu hasłem panelu
  (włączany per panel w panelu administracyjnym auth servera). Bundle:
  - `POST /api/login` przekazuje `turnstile_token` z body do `POST /api/auth/backend/login` (weryfikuje go tylko auth
    server, bundle nic nie sprawdza);
  - 403 `turnstile_failed` → 403 `{error, code: "turnstile_failed"}` (rozwiąż widget ponownie), 503
    `turnstile_unavailable` → 503 z `Retry-After: 30` (Cloudflare nie odpowiada, fail-closed);
  - nowa publiczna trasa `GET /api/login/turnstile` → `{enabled, siteKey?, action?}` (proxy do
    `GET /api/auth/backend/login/turnstile` z Basic panelu; starszy auth server = `{enabled: false}`);
  - `AuthBackendClient::login(..., ?string $turnstileToken)`, `AuthBackendClient::turnstileConfig()`,
    `AuthBackendTurnstileException`.
- **Uwaga przy aktualizacji:** `/api/login/turnstile` musi być publiczna. Projekt z ręcznym `security.yaml` dopisuje
  `login/turnstile` do firewalla `login` i do reguły `PUBLIC_ACCESS` (`auth-client:doctor` pokaże brak). Bez nowego
  bundla logowanie działa, dopóki Turnstile panelu jest wyłączony — po włączeniu każde logowanie dostaje 403.
- **Porty:** pobierz `{enabled, siteKey, action}` z `GET /api/auth/backend/login/turnstile` (Basic) i wystaw je stronie
  logowania; token widgetu (`cf-turnstile-response`) wyślij jako `turnstile_token` w body
  `POST /api/auth/backend/login`; 403 `turnstile_failed` / 503 `turnstile_unavailable` przekaż frontowi z kodem.

## [0.8.8]

### Security

- **„Zapamiętaj urządzenie” z tokenem urządzenia** (audyt W5, 2026-12). Auth server pomija 2FA tylko wtedy, gdy
  przeglądarka okaże losowy token urządzenia (sam fingerprint dało się zgadnąć). Po `login/mfa` lub `session/mfa`
  z `remember_device` auth server zwraca `device_token`; bundle zapisuje go w ciasteczku HttpOnly `trusted_device`
  (30 dni, ta sama ścieżka/domena co BEARER; wylogowanie go nie usuwa) i wysyła jako `device_token` przy
  `POST /api/auth/backend/login`. Bez nowego bundla logowanie działa, ale 2FA jest wymagane za każdym razem.
  `TokenPair::$deviceToken` (opcjonalne).
- **Porty:** po `/login/mfa` i `/session/mfa` zapisz `device_token` z odpowiedzi (jeśli jest) w ciasteczku HttpOnly
  przeglądarki (30 dni); przy `/api/auth/backend/login` wyślij je w body jako `device_token`. Format: 43 znaki
  `[A-Za-z0-9_-]`. Bez tego „zapamiętaj urządzenie” nie działa (zawsze kod 2FA) — nic poza tym się nie psuje.

## [0.8.7]

### Security

- **Ochrona CSRF po Origin** (audyt M6, 2026-12). Nowy `OriginCheckListener`: POST/PUT/PATCH/DELETE z ciasteczkiem
  sesji (`BEARER` / `refresh_token`) przechodzi tylko z originu backendu albo pasującego do
  `origin_check.allowed_origin_pattern` (domyślnie env `CORS_ALLOW_ORIGIN`, ten sam regex co nelmio). W przeciwnym
  razie **403 `origin_not_allowed`**. Ciasteczka sesji żyją na całej domenie z SameSite=Lax, więc bez tego skrypt
  z dowolnej innej subdomeny mógł wysłać zmianę z ciasteczkami usera. Bez zmian: żądania bez Origin (serwery),
  z `X-Api-Token`, GET, webhooki. Wyłączenie: `origin_check.enabled: false`.
- **Uwaga przy aktualizacji:** front panelu musi być w `CORS_ALLOW_ORIGIN` (instalator bundla już to ustawia). Jeśli
  konsument nie ma tej zmiennej, dozwolony jest tylko ten sam origin co backend.
- **Porty:** przy POST/PUT/PATCH/DELETE z ciasteczkiem sesji sprawdzaj `Origin` (brak = przepuść, `null` albo spoza
  listy dozwolonych = 403 `{error, code: "origin_not_allowed"}`); pomijaj żądania z `X-Api-Token`.
- **Kontekst resource servera (nie paczka):** od 2026-12 główne API odrzuca żądania z JWT bez rozpoznanego panelu w `Origin`
  (403 `panel_origin_required`, audyt H2). Serwer / skrypt wołający to API z JWT musi wysłać Origin swojego panelu;
  klienci maszynowi używają `X-Api-Token`.

## [0.8.6]

### Changed

- **`cookie.same_site` przyjmuje zmienną env** (audyt N10, 2026-12), np. `'%env(AUTH_COOKIE_SAMESITE)%'`: `lax` na prod,
  `none` na klastrze dev, z którym pracuje front na localhost — jeden plik konfiguracji. Wartość jest sprawdzana przy
  starcie (`lax` | `strict` | `none`, wielkość liter i spacje bez znaczenia); literówka = błąd zamiast ciasteczka bez SameSite.
  Bez zmian dla istniejącej konfiguracji (domyślnie `lax`).

## [0.8.5]

### Security

- **Fail-closed przy awarii auth servera** (audyt S2, 2026-12). Gdy introspekcja kończy się timeoutem, błędem
  transportu albo 5xx (także przy otwartym circuit breakerze), `AuthValidationListener` odpowiada
  **503 `auth_unavailable`** z `Retry-After` zamiast wpuszczać usera na ostatnich znanych rolach. 503, nie 401:
  front nie odświeża tokenu i nie kasuje sesji — po powrocie auth servera wszystko działa dalej. Nadal wpuszczany
  jest user sprawdzony w ciągu `validation_cache_ttl` (domyślnie 30 s).
- **Porty:** auth server niedostępny / 5xx przy walidacji sesji → 503 `{error, code: "auth_unavailable"}`
  z `Retry-After`, nigdy „przepuść” ani 401.

## [0.8.4]

### Security

- **Pierwszy kontakt z userem bez ról z JWT** (audyt S2, 2026-12). `UserMirrorSyncer::upsert()` tworzy lokalną
  kopię (Doctrine i stateless) z pustymi rolami panelu. Wcześniej brał `panel_roles` z JWT — a JWT jest SSO dla
  wszystkich paneli, więc były to role panelu, na którym user się ZALOGOWAŁ (np. ADMIN w edytorze). Przy awarii
  auth servera (`AuthValidationListener` fail-open) user mógł dostać w tym panelu cudze role. Teraz role
  ustawia wyłącznie introspekcja (`syncFromMe`, ten sam request). Już zsynchronizowani userzy — bez zmian.
- **Porty:** przy pierwszym kontakcie zakładaj usera bez ról; role tylko z `/api/auth/backend/introspect`
  (port AFS już tak robi).

## [0.8.3]

### Docs

- AI_INTEGRATION.md: wariant **(d) Port paczki** — kontrakt z auth serverem i checklista dla aplikacji bez bundla.
  Od teraz wpisy w CHANGELOG mają linię „Porty:”, gdy zmiana dotyczy kontraktu.

## [0.8.2]

### Added

- **Kontekst klienta przy weryfikacji X-Api-Token:** `introspectApiToken()` wysyła do auth servera
  `X-Client-Ip`, `X-Client-User-Agent` i `X-Client-Path` (ścieżka endpointu konsumenta, max 512 znaków)
  bieżącego requestu — `ClientContextProvider::forApiTokenIntrospection()`. Auth server używa ich
  wyłącznie do monitoringu użycia tokenów (adresy IP, endpointy), nigdy do decyzji. Bez requestu
  (CLI / worker) — jak dotąd, tylko token. `X-Device-Fp` nie jest wysyłany (klient maszynowy).
  Wstecznie zgodne: starszy auth server ignoruje te nagłówki.
- **Porty:** przy `POST /api/auth/backend/api-token/verify` wysyłaj `X-Client-Ip`, `X-Client-User-Agent`
  i `X-Client-Path` bieżącego requestu (bez requestu — nic). AI_INTEGRATION.md → (d) Port paczki.

## [0.8.1]

### Changed (wymaga akcji)

- **Usunięto domyślny adres auth servera — `AUTH_BASE_URL` wymagany** (jak `AUTH_PANEL_ID`, `AUTH_CLIENT_ID`,
  `AUTH_CLIENT_SECRET`). `base_url` = `%env(AUTH_BASE_URL)%`, bez fallbacku; usunięta stała
  `Configuration::DEFAULT_BASE_URL` i parametr `auth_client.default_base_url`. Brak zmiennej: `auth-client:doctor`
  zgłasza ✘ z podpowiedzią (wartość z bazy dostępów, `secret_to_env`), `auth-client:install` dopisuje pusty
  `AUTH_BASE_URL=` do `.env`. Aplikacje, które ustawiały `AUTH_BASE_URL` (albo `auth_client.base_url`) — bez zmian.

### Added

- `AI_INTEGRATION.md` — instrukcja integracji dla agentów AI (drzewo decyzji: backend z bundlem / front wprost do
  auth servera / serwis z `X-Api-Token`; przepisy scalania z istniejącym kodem; pułapki; testy ręczne). Jest w paczce
  composer (brak `export-ignore`); `auth-client:install` i `auth-client:doctor` wypisują ścieżkę do niej
  (`Musikhood\AuthClient\AiGuide`).

### Docs

- Nazwy wewnętrzne i adresy konkretnej infrastruktury usunięte z dokumentacji, komentarzy i testów — przykłady
  `example.com`. Test `tests/Meta/NoInternalNamesTest.php` pilnuje, żeby nie wróciły.

- INTEGRATION.md: front `@musikhood-dev/auth-client` ≥ 2.3.1 z wersją wprost (`latest` to 2.1.0), etykieta
  „Dodaj panel”, odesłanie do wariantu bez własnego backendu.

## [0.8.0]

Instalacja „bez konfiguracji”: integrator podaje tylko dane panelu w env (`AUTH_PANEL_ID`, `AUTH_CLIENT_ID`,
`AUTH_CLIENT_SECRET`), resztę robią `auth-client:install` i `auth-client:doctor`. Minor, wstecznie zgodny dla
aplikacji z własnym repozytorium userów i pełną konfiguracją (integracje z 0.7 działają bez zmian w kodzie).

### Added

- **Tryb bezstanowy (domyślny):** bez implementacji `PanelUserRepositoryInterface` w kontenerze bundle używa
  wbudowanego `Security\Stateless\StatelessPanelUserRepository` + `StatelessPanelUser` — bez encji, tabeli
  i migracji. User z JWT + introspekcji; snapshot w `cache.app` (TTL 24 h), więc role zmienione w panelu administracyjnym
  propagują się w ≤ `validation_cache_ttl` jak przy tabeli. Mapa tożsamości per request czyszczona przez
  `kernel.reset` (worker mode). Własne repozytorium (`#[AsAlias]`) → działa jak dotąd.
- **`bin/console auth-client:install`** (`--dry-run`, `--yes`, `--no-doctor`): `.env` (klucze `AUTH_*`
  i `SYMFONY_TRUSTED_PROXIES=private_ranges`, tylko gdy nie są zdefiniowane w `.env` ani w środowisku), import
  tras, `security.yaml` (brak pliku / domyślny Symfony → pełna konfiguracja; własne firewalle → analiza pokrycia,
  przy braku — dokładny fragment do wklejenia, plik nienaruszony), `nelmio_cors.yaml` (credentials,
  `X-Device-Fp`, `Retry-After`; edycja weryfikowana ponownym parsowaniem), `framework.trusted_proxies` dla
  Symfony < 7.2. Pokazuje diff i pyta przed zapisem; drugi run nic nie zmienia; na końcu uruchamia doctor.
- **`bin/console auth-client:doctor`** (`--access-token`): ciasteczka — `same_site=none` bez `secure` = ostrzeżenie,
  `none` przy froncie w tej samej domenie co API = podpowiedź „lax wystarczy”; env, osiągalność auth servera (JWKS), poprawność
  `client_id`/`client_secret` (introspekcja bez tokenu — bez zmian w auth serverze), trasy 2FA na auth serverze,
  zgodność `panel_id` z klientem (z tokenem), pokrycie tras w security (żywa konfiguracja), CORS, ciasteczka,
  trusted proxies, wersja. ✔ / ! / ✘ z podpowiedzią; exit code 1 przy błędzie; bez wypisywania sekretów.
- `Routing\PublicRoutes` — jedno źródło listy tras publicznych (install, doctor, `AuthValidationListener`, testy).
- `AuthCookieFactory::cookieDomain()`, `isSecure()`, `sameSite()` (dla doctora).
- Zależność `symfony/console`.

### Changed

- **Domyślne wartości konfiguracji** — `config/packages/auth_client.yaml` jest opcjonalny:
  `base_url` = env `AUTH_BASE_URL`, bez niego wbudowany adres produkcyjny (usunięty w 0.8.1);
  `panel_id` / `client_id` / `client_secret` = `%env(AUTH_PANEL_ID|AUTH_CLIENT_ID|AUTH_CLIENT_SECRET)%`;
  `cookie.domain` = `%env(default::AUTH_COOKIE_DOMAIN)%`; `cookie.same_site` bez zmian `lax`, `secure` bez zmian
  `true`. Aplikacje ustawiające te klucze jawnie — bez zmian. `same_site: none` ustaw tylko, gdy front i API
  są w różnych domenach rejestrowalnych (subdomeny jednej domeny, np. `panel.example.com` / `panel-api.example.com`,
  działają z `lax`); wymaga `secure: true`.
- `AuthCookieFactory`: pusta domena (np. nieustawione `AUTH_COOKIE_DOMAIN`) = ciasteczko host-only (wcześniej
  pusty atrybut `Domain=`).
- `AuthValidationListener` pomija wszystkie trasy z `PublicRoutes` (doszły `/api/token/invalidate` i webhook —
  na nich i tak nie ma sesji JWT).

### Removed

- `Security\MissingPanelUserRepository` (stub rzucający wyjątek) — zastąpiony trybem bezstanowym.

### Recipe Flex (`symfony-recipes` 0.8)

- `auth_client.yaml` z 4 liniami env, `.env` z prod `AUTH_BASE_URL` i pustymi danymi panelu, post-install:
  „uzupełnij env → `auth-client:install` → `auth-client:doctor`”. Endpoint Flex jest opcjonalny (bez niego
  `auth-client:install` dopisuje trasy i `.env`).

## [0.7.0]

2FA (TOTP), wiązanie sesji z urządzeniem i kontekst klienta dla auth servera. Minor, wstecznie
zgodny: auth server bez pola `code` w błędach / panel z polityką 2FA `off` = zachowanie jak w 0.6.

### Added

- **Trasy 2FA:** `POST /api/login/mfa` (drugi krok logowania → ciasteczka), `POST /api/session/mfa`
  (step-up, refresh token z ciasteczka → nowe ciasteczka), `POST /api/mfa/enrollment/request`
  (`{password}` w body — wymagane aktualne hasło, sama sesja nie wystarcza; → `{enrollment_url}`;
  401 `invalid_credentials`, 409 `mfa_already_enabled`, 429). Wszystkie autoryzują się refresh tokenem —
  dodaj je do publicznego firewalla `login` (README → „Skonfiguruj security").
- **`AuthBackendClient`:** `loginMfa()`, `sessionMfa()`, `requestMfaEnrollment($refreshToken, $password)`; `login()` / `refresh()`
  z opcjonalnym `$device`. Mapowanie `code` z body na wyjątki: `AuthBackendMfaRequiredException`
  (`mfaToken`, `methods`), `AuthBackendMfaEnrollmentRequiredException` (`enrollmentUrl`),
  `AuthBackendMfaStepUpException`, `AuthBackendMfaInvalidCodeException`, `AuthBackendMfaTokenExpiredException`,
  `AuthBackendDeviceMismatchException`, `AuthBackendMfaAlreadyEnabledException`,
  `AuthBackendTooManyAttemptsException` (`retryAfter`), `AuthBackendInvalidCredentialsException`
  (401 `invalid_credentials`). Są podklasami dotychczasowych wyjątków
  (fail-closed dla starego kodu).
- **Kontekst end-usera:** `ClientContextProvider` — przy `/api/auth/backend/*` nagłówki `X-Client-Ip`,
  `X-Client-User-Agent`, `X-Device-Fp` i `device` z body przeglądarki.
- **`JwtClaims`:** `amr`, `sessionId` (`sid`), `deviceFpHash` (`fph`).
- **Config `auth_client.device_binding.mode`** (`off` | `observe` | `enforce`, default `observe`):
  `JwtCookieAuthenticator` porównuje `fph` z `X-Device-Fp`; w `enforce` 401 `device_mismatch_recheck` —
  także gdy nagłówka brak przy tokenie z `fph` (skradziony BEARER nie działa po pominięciu nagłówka).
- `AuthErrorResponse` — odpowiedzi `{error, code, ...}` zgodne z auth serverem.
- 401 `mfa_code_reused` (poprawny kod z już użytego kroku czasowego) → `AuthBackendMfaInvalidCodeException`
  z `errorCode = 'mfa_code_reused'` / `isReused()`; trasy 2FA bundla przekazują `code` frontowi 1:1
  (auth-client: `MfaInvalidCodeError.reason === 'reused'`).
- Uwaga: po konfiguracji 2FA z linku wydanego przez bundle auth server NIE loguje usera automatycznie
  (ciasteczka bundla żyją na backendzie konsumenta) — user loguje się ponownie, już z kodem.

### Changed

- `/api/login`: 401 `mfa_required` (z `mfa_token`, bez ciasteczek) i 403 `mfa_enrollment_required`
  (z `enrollment_url`) przechodzą do frontu; zwykłe 401 nadal „Nieprawidłowy login lub hasło." (+ `code`).
  429 `too_many_attempts` + `Retry-After`.
- `AuthValidationListener`: introspekcja 403 `mfa_step_up` / `mfa_enrollment_required` → odpowiedź 403
  z tym samym `code` (bez linku konfiguracji, bez czyszczenia ciasteczek, bez cache). Pomija trasy 2FA bundla.
- `/api/token/refresh`: 401 `device_mismatch` → 401 z `code` + czyszczenie ciasteczek; refresh forwarduje `device`.
- `AuthBackendUnauthorizedException` / `AuthBackendForbiddenException` nie są już `final` (podklasy 2FA).
- `LoginController` deleguje wydanie sesji do `AuthSessionIssuer` (zachowanie bez zmian).

### Recipe Flex (`symfony-recipes`) — do zrobienia osobno

- `config/packages/auth_client.yaml`: dopisać sekcję `device_binding: { mode: observe }`.
- Instrukcja security (post-install message): wzorzec firewalla `login` i `access_control`
  z trasami `login/mfa`, `session/mfa`, `mfa/enrollment/request`.
- Notatka o CORS: `allow_headers` += `X-Device-Fp`, `expose_headers` += `Retry-After`.

## [0.4.0]

Panel-agnostyczne SSO cross-panel. Te same ciasteczka (BEARER + refresh_token)
są ważne na KAŻDYM panelu w domenie; o dostępie do konkretnego panelu rozstrzyga
backendowa introspekcja, a nie claim `aud` w tokenie.

### Changed (kontrakt 401 vs 403)

- **`JwtValidator`: ZDJĘTA twarda bramka `aud`.** Token nie jest już odrzucany,
  gdy `aud`/`panel_id` wskazuje inny panel — walidujemy podpis (JWKS), `iss`,
  `exp`. Claimy `aud`/`panel_id` zostają informacyjne. Usunięto zależność
  `$authPanelId` z `JwtValidator` (API-token flow w `ApiTokenAuthenticator`
  NADAL bramkuje po panelu — to osobny mechanizm, bez zmian).
- **`JwtClaims::$panelId` jest teraz `?string`** (opcjonalny) — token panel-agnostyczny.
- **`AuthValidationListener`: introspekcja zamiast `/me`.** Per-request walidacja
  woła nowy `POST /api/auth/backend/introspect` (HTTP Basic — panel ustala auth
  server z poświadczeń klienta, NIE z Origin; s2s nie wysyła Origin). Mapowanie:
  - **403** (brak dostępu do panelu, sesja ŻYJE) → `AccessDeniedHttpException`
    → 403 do frontu. Front (paczka JS) klasyfikuje jako `PanelAccessDeniedError`:
    BEZ refreshu, BEZ czyszczenia ciasteczek, BEZ broadcastu — sesja na innych
    panelach żyje.
  - **401** (sesja martwa: token nieważny/wygasły, iss/ver, konto disabled) →
    `UnauthorizedHttpException` → front robi refresh; jeśli i to padnie, czyszczenie.
  - **5xx/transport** → fail OPEN + circuit breaker (NIE wylogowujemy przy awarii mastera).
- **`RefreshTokenController`: 403 NIGDY nie czyści ciasteczek.** Mapowanie:
  403 → 403 bez `clear()`; 401 → 401 + `clear()` (jedyny przypadek czyszczenia);
  5xx → 503 bez `clear()`.

### Added

- `AuthBackendClient::introspectJwt()` — introspekcja JWT przez
  `POST /api/auth/backend/introspect`. W ODRÓŻNIENIU od `getCurrentUser()` NIE
  połyka 403: 401 → `AuthBackendUnauthorizedException`, 403 →
  `AuthBackendForbiddenException` (z komunikatem z body), 5xx/transport →
  `AuthBackendException`.

## [0.3.2] - 2026-06-09

### Fixed

- `JwtCookieAuthenticator::supports()` zwraca teraz `false`, gdy żądanie niesie
  nagłówek API tokenu (`X-Api-Token`) — ustępuje `ApiTokenAuthenticatorowi`.
  Wcześniej `supports()` był `null` (zawsze próbuj), więc po udanej autoryzacji
  API tokenem Symfony odpalał kolejny wspierający authenticator (JwtCookie),
  ten padał na „Brak ciasteczka BEARER" i nadpisywał sukces odpowiedzią 401.
  Efekt: 401 mimo ważnego API tokenu. Cookie flow bez nagłówka — bez zmian.
- Wstrzyknięto `$apiTokenHeader` (bind `%auth_client.api_token.header%`) do
  konstruktora `JwtCookieAuthenticator`.

### Added

- `Security\ApiTokenAuthenticator` — drugi sposób autoryzacji obok JWT-cookie:
  per-user-per-panel API token w nagłówku `X-Api-Token`. Klient maszynowy łączy
  się bez logowania, ciasteczek ani refreshu. `supports()` = true tylko gdy
  nagłówek obecny, więc współistnieje z `JwtCookieAuthenticator` (brak kolizji;
  bez nagłówka stary cookie flow bez zmian). Weryfikacja live przez introspekcję
  na auth serverze → rewokacja natychmiastowa. Fail-closed gdy auth server
  niedostępny. Asercja `panelId` z introspekcji == skonfigurowany `panel_id`.
- `AuthBackendClient::introspectApiToken()` — `POST /api/auth/backend/api-token/verify`
  (HTTP Basic client creds + nagłówek `X-Api-Token`). 401 → `null`, 5xx/transport
  → `AuthBackendException`.
- Konfiguracja `auth_client.api_token` (`enabled` default true, `header` default
  `X-Api-Token`, `cache_ttl` default 0 = bez cache → natychmiastowa rewokacja).
- `phpstan.neon.dist` — config dla statycznej analizy (level 8 + phpstan-symfony).

## [0.3.0] - 2026-05-28

### Added

- Webhook endpoint `POST /api/auth-client/webhook/user-invalidated` — 0s
  revocation. Auth server pushuje inwalidację usera (disable / password change /
  panel removal) zamiast czekać, aż konsument dogoni zmianę przez `/me` poll
  (~30s). Latency spada do setek ms.
- `WebhookJwtValidator` + `WebhookClaims` — verify-only walidacja webhook JWT
  (RS256, reuse `JwksProvider` z user JWT). `aud` musi dokładnie odpowiadać
  `panel_id` konsumenta; webhook do innego panelu / mirror jest odrzucony.
- `UserTokenVersionStore` — cache PSR (TTL 30d) trzymający ostatnią znaną
  `tokenVersion` per user, zasilany webhookiem.
- `JwtClaims::tokenVersion` (`?int`) — claim `ver` z user JWT; `null` dla starych
  tokenów wystawionych zanim auth server wdrożył versioning.
- `AuthValidationListener::invalidateValidatedCache()` — publiczna metoda
  resetująca cache walidacji usera (wołana przez webhook).

### Changed

- `JwtCookieAuthenticator` sprawdza claim `ver` przeciw `UserTokenVersionStore`.
  Null-safe: brak `ver` w tokenie lub brak wpisu w store = pass (no-op, `/me`
  poll dogoni inwalidację). Mismatch = 401 natychmiast.

### Migration guide

1. `composer update musikhood/auth-client-bundle`.
2. Dodaj do `config/packages/security.yaml` regułę **PRZED** catch-all `^/api`:

   ```yaml
   access_control:
       - { path: ^/api/auth-client/webhook/, roles: PUBLIC_ACCESS }
   ```

   Webhook ma własną autoryzację kryptograficzną (podpis JWT auth servera) —
   model jak weryfikacja podpisu webhooków Stripe/GitHub, NIE dziura w security.
   `JwtCookieAuthenticator` paczki działa w trybie lazy (`supports()` zwraca
   `null`), więc `PUBLIC_ACCESS` wystarcza — Symfony pomija wtedy authenticator
   dla tej ścieżki (osobny firewall nie jest potrzebny).
3. W panelu admin auth servera ustaw pole „Webhook URL" dla swojego panelu na
   bazowy URL swojego backendu (np. `https://api.example.com`). Auth server
   dokleja ścieżkę `/api/auth-client/webhook/user-invalidated`.
4. Upewnij się, że `cache.app` jest skonfigurowane (Redis zalecany — współdzieli
   stan między procesami i przeżywa restart).
5. Monolog tip: jeśli używasz `fingers_crossed` z `action_level: error` (typowy
   prod default), logi `webhook.received` (info) będą buforowane i tracone, gdy
   webhook kończy się 200 OK. Żeby je widzieć, dodaj osobny handler/channel ze
   `stream` do `php://stderr` na poziomie `info`.

## [0.2.5] - 2026-05-19

### Fixed

- 403 z auth servera (brak dostępu do panelu, konto disabled) zwracało
  do frontu 503 "Usługa uwierzytelniania niedostępna" — myląca informacja,
  bo usługa działała poprawnie i to user nie miał uprawnień.

  Teraz `LoginController` zwraca 403 z oryginalnym komunikatem z auth
  servera (np. "Użytkownik … nie ma dostępu do panelu …" albo
  "Konto jest zablokowane."). Pozwala konsumentowi pokazać użytkownikowi
  prawdziwy powód odmowy.

### Added

- `AuthBackendForbiddenException` — nowy typ wyjątku dla 403 z auth
  servera. Niesie tekst z pola `error` w body odpowiedzi w `message`.
  Konsument może go łapać osobno od ogólnego `AuthBackendException`.
- `AuthBackendClient::extractErrorMessage()` — wewnętrzny helper
  parsujący `error` z JSON body.

## [0.2.4] - 2026-05-19

### Changed

- Spolszczone wszystkie komunikaty błędów zwracane do frontendu (pole
  `error` w response JSON). Wcześniej user widział w panelach np.
  "Unauthorized", "Invalid credentials" — teraz wraca polski tekst.

  Zmienione komunikaty:
  - `LoginController`: "Missing credentials" → "Brak loginu lub hasła.",
    "Invalid credentials" → "Nieprawidłowy login lub hasło.",
    "Authentication service unavailable" → "Usługa uwierzytelniania niedostępna.",
    "Authentication misconfigured" → "Błąd konfiguracji uwierzytelniania."
  - `RefreshTokenController`: "Unauthorized" → "Brak autoryzacji.",
    "Authentication service unavailable" → "Usługa uwierzytelniania niedostępna."
  - `JwtCookieAuthenticator` (start + onAuthenticationFailure):
    "Unauthorized" → "Brak autoryzacji."
  - `AuthValidationListener` (UnauthorizedHttpException reason):
    "Token no longer valid upstream" → "Token nie jest już ważny na serwerze uwierzytelniania.",
    "Account disabled upstream" → "Konto zostało zablokowane."

  Struktura response (klucze JSON, kody statusów) bez zmian.

## [0.2.2] - 2026-05-07

### Added

- `cookie.domain` — opcjonalny atrybut Domain dla ciasteczek BEARER i
  refresh_token. Domyślnie null (host-only). Ustaw np. `.example.com` żeby
  ciasteczka działały dla wszystkich subdomen tej parent domain. Niezbędne
  gdy front i backend są na różnych subdomenach (cross-subdomain) — bez
  Domain browser traktuje cookie z backendu jako "innego origin" i nie
  wysyła go z requestów frontu, mimo `SameSite=None; Secure`.

  Przykład: front na `app.example.com`, backend na `api.example.com` →
  ustaw `cookie.domain: .example.com` w consumer config, np. przez env
  `AUTH_COOKIE_DOMAIN`.

  Pusty string traktowany jak null (przydatne gdy env nie jest ustawione).

## [0.2.1] - 2026-05-07

### Fixed

- `UserMirrorSyncer::upsert(JwtClaims)` zachowywał się jak full update przy
  istniejącej lokalnej kopii — claimy z JWT (potencjalnie stale, bo auth
  server nie podbija tokenVersion przy zmianach ról) nadpisywały świeżo
  zsynchronizowane dane z `syncFromMe()`. Objawiało się migotaniem ról
  między requestami: po `F5` świeże role z `/me`, po kolejnym `F5` —
  stare role z JWT.
  Teraz `upsert()` jest **bootstrap only** — przy istniejącej kopii zwraca
  ją bez zmian. Pełna synchronizacja jest wyłączną odpowiedzialnością
  `AuthValidationListener` → `syncFromMe()` (cache TTL ~30 s).

## [0.2.0] - 2026-05-07

Wersja zsynchronizowana z auth serverem (commit `797be72`), gdzie
displayName został wprowadzony jako pełnoprawne pole encji użytkownika,
a `/api/v1/user/me` rozszerzono o panel context i flagę `disabled`.

### Breaking changes

- **`JwtClaims::$username` zmienione na `JwtClaims::$displayName`.**
  Konsumenci paczki nie wołają `JwtClaims` bezpośrednio, więc upgrade nie
  wymaga zmian w kodzie aplikacji — jedynie schemat tabeli `users` musi
  mieć kolumnę `display_name` (`docs/example-migration.sql` od początku
  miał, ale przy upgrade z v0.1.x sprawdź jeśli używałeś własnej migracji).
- **`JwtCookieAuthenticator` przestaje sprawdzać lokalne
  `$user->isDisabled()` przy authenticate.** Gating disabled userów jest
  teraz robiony wyłącznie przez `AuthValidationListener` po udanym `/me`
  (cache TTL ~30s). Rozwiązuje to dotychczasowy lock-in: po odblokowaniu
  konta w panelu admin auth servera użytkownik znowu działa bez konieczności
  ponownego logowania.
- **`UserData` ma 5 nowych wymaganych pól w konstruktorze**: `displayName`,
  `panelId`, `panelName`, `panelRoles`, `disabled`. Konsumenci paczki nie
  konstruują tego DTO, więc nie ma to praktycznych konsekwencji — paczka
  parsuje payload `/me` wewnętrznie.

### Added

- `UserMirrorSyncer::syncFromMe(UserData)` — pełna synchronizacja lokalnej
  kopii użytkownika z payloadu `/api/v1/user/me`. Aktualizuje displayName,
  role per-panel i flagę disabled.
- `AuthValidationListener` po udanym `/me` woła `syncFromMe()` —
  zmiany w panelu admin auth servera (zmiana ról, displayName,
  blokada/odblokowanie) propagują się do mikroserwisu w czasie cache TTL
  (~30s) bez konieczności podbijania `tokenVersion`.
- `MeController` wystawia teraz pole `displayName` w odpowiedzi `/api/v1/user/me`.
- `AuthValidationListener` odrzuca request 401 gdy `/me` zwraca 200 z
  `disabled: true` (token jeszcze ważny, ale konto zablokowane). Front
  interceptor odpali wtedy `/api/token/refresh`, który auth server odrzuci
  i wyczyści ciasteczka.

### Changed

- `JwtValidator` czyta `display_name` z claimu, z fallbackiem na `username`
  dla starszych tokenów wystawionych przed migracją auth servera.
- `AuthBackendClient::buildUserData` parsuje pełny payload `/me`
  (displayName, panelId, panelName, panelRoles, disabled).

## [0.1.3] - 2026-05-07

### Fixed

- `composer require musikhood/auth-client-bundle` nie wywala już błędu
  "Cannot autowire `PanelUserRepositoryInterface`" przy automatycznym
  `cache:clear` w post-install. Bundle rejestruje teraz stub
  (`MissingPanelUserRepository`) jeśli konsument nie podpiął jeszcze
  swojej implementacji repo. Stub rzuca jasny `RuntimeException`
  z polskim komunikatem dopiero przy pierwszym realnym użyciu auth flow,
  kierując do README. Po dodaniu `#[AsAlias]` (lub aliasu w
  `services.yaml`) Symfony automatycznie używa prawdziwego repo —
  stub jest nadpisywany przy najbliższym `cache:clear`.

## [0.1.2] - 2026-05-06

### Changed

- README, dokumentacja w `docs/` i post-install message Flex recipe
  przetłumaczone na język polski.
- Przykładowe `UserRepository` z `docs/example-repository.php` używa teraz
  atrybutu `#[AsAlias]` zamiast YAML-owego aliasu — wymaga Symfony 6.1+,
  zero zmian w `services.yaml` po stronie konsumenta.

## [0.1.1] - 2026-05-06

### Added

- Symfony Flex recipe at [musikhood/symfony-recipes](https://github.com/musikhood/symfony-recipes)
  automating bundle registration, default config templates, env vars and a
  post-install message listing the manual setup steps.

### Changed

- README rewritten with full installation walkthrough, complete reference
  implementations of `User` and `UserRepository`, the security.yaml snippet
  to copy by hand, and a configuration reference for every supported key.

## [0.1.0] - 2026-05-06

### Added

- Initial release, extracted from a microservice's local `src/AuthClient/` module.
- Cookie-based auth flow: `/api/login`, `/api/logout`, `/api/token/refresh`, `/api/v1/user/me`.
- JWT validation via JWKS (cached, with rotation-aware refresh on unknown `kid`).
- Per-request introspection against the auth server with TTL cache and circuit breaker.
- Lazy upsert of the local user mirror on every authenticated request.
- `PanelUserInterface` and `PanelUserRepositoryInterface` contracts for the consumer
  to plug in its own ORM-backed entity and repository.
