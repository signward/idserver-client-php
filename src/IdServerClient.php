<?php

declare(strict_types=1);

namespace Signward\IdServer;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Exception\GuzzleException;
use Psr\Http\Message\ResponseInterface;
use Signward\IdServer\Exceptions\DiscoveryException;
use Signward\IdServer\Exceptions\InvalidTokenException;
use Signward\IdServer\Exceptions\TokenExchangeException;
use Signward\IdServer\Exceptions\UserInfoException;
use Signward\IdServer\Models\TokenResponse;
use Signward\IdServer\Models\User;

/**
 * Synchronous OIDC client for Signward Identity Server.
 *
 * Implements the Authorization Code + PKCE flow, token exchange, userinfo, and
 * local JWT validation using the server's JWKS. The discovery document and JWKS
 * are fetched lazily and cached for the lifetime of the client; call
 * {@see refreshMetadata()} to force a reload (e.g. after a key rotation).
 */
final class IdServerClient
{
    private readonly string $authority;

    private readonly ClientInterface $http;

    /** @var array<string, mixed>|null */
    private ?array $discoveryDoc = null;

    /** @var array<string, mixed>|null */
    private ?array $jwksDoc = null;

    public function __construct(
        public readonly IdServerOptions $options,
        ?ClientInterface $httpClient = null,
    ) {
        $this->authority = rtrim($options->authority, '/');
        $this->http = $httpClient ?? new GuzzleClient([
            'timeout' => $options->timeout,
            'verify' => $options->verifySsl,
            'http_errors' => false,
        ]);
    }

    /**
     * Convenience constructor mirroring the positional style of the other SDKs.
     */
    public static function create(
        string $authority,
        string $clientId,
        ?string $clientSecret = null,
    ): self {
        return new self(new IdServerOptions(
            authority: $authority,
            clientId: $clientId,
            clientSecret: $clientSecret,
        ));
    }

    // --- Discovery / JWKS -----------------------------------------------------

    /**
     * Return the cached OIDC discovery document (fetching it if needed).
     *
     * @return array<string, mixed>
     */
    public function discovery(): array
    {
        if ($this->discoveryDoc === null) {
            $this->loadMetadata();
        }

        return $this->discoveryDoc;
    }

    /**
     * Return the cached JWKS (fetching it if needed).
     *
     * @return array<string, mixed>
     */
    public function jwks(): array
    {
        if ($this->jwksDoc === null) {
            $this->loadMetadata();
        }

        return $this->jwksDoc;
    }

    /**
     * Force a reload of the discovery document and JWKS.
     */
    public function refreshMetadata(): void
    {
        $this->discoveryDoc = null;
        $this->jwksDoc = null;
        $this->loadMetadata();
    }

    private function loadMetadata(): void
    {
        try {
            $resp = $this->doRequest('GET', $this->authority . '/.well-known/openid-configuration');
            if ($resp->getStatusCode() >= 400) {
                throw new DiscoveryException('Discovery document returned HTTP ' . $resp->getStatusCode());
            }
            $discovery = json_decode((string) $resp->getBody(), true);
        } catch (GuzzleException $exc) {
            throw new DiscoveryException('Failed to fetch OIDC discovery document: ' . $exc->getMessage(), 0, $exc);
        }

        if (!is_array($discovery)) {
            throw new DiscoveryException('Discovery document is not valid JSON');
        }
        $this->discoveryDoc = $discovery;

        $jwksUri = $discovery['jwks_uri'] ?? null;
        if (!is_string($jwksUri) || $jwksUri === '') {
            throw new DiscoveryException('Discovery document missing jwks_uri');
        }

        try {
            $resp = $this->doRequest('GET', $jwksUri);
            if ($resp->getStatusCode() >= 400) {
                throw new DiscoveryException('JWKS returned HTTP ' . $resp->getStatusCode());
            }
            $jwks = json_decode((string) $resp->getBody(), true);
        } catch (GuzzleException $exc) {
            throw new DiscoveryException('Failed to fetch JWKS: ' . $exc->getMessage(), 0, $exc);
        }

        if (!is_array($jwks)) {
            throw new DiscoveryException('JWKS is not valid JSON');
        }
        $this->jwksDoc = $jwks;
    }

    // --- Authorization URL ----------------------------------------------------

    /**
     * Build an authorization URL for the Authorization Code flow.
     *
     * This method does not hit the network. For PKCE, prefer
     * {@see authorizeUrlWithPkce()} which generates the code verifier for you.
     *
     * @param string|string[]|null   $scope
     * @param array<string, string>  $extraParams
     */
    public function authorizeUrl(
        string $redirectUri,
        string|array|null $scope = null,
        ?string $state = null,
        ?string $nonce = null,
        ?string $codeChallenge = null,
        ?string $codeChallengeMethod = null,
        array $extraParams = [],
    ): string {
        if (is_array($scope)) {
            $scopeStr = implode(' ', $scope);
        } elseif ($scope === null) {
            $scopeStr = implode(' ', $this->options->scopes);
        } else {
            $scopeStr = $scope;
        }

        $params = [
            'response_type' => 'code',
            'client_id' => $this->options->clientId,
            'redirect_uri' => $redirectUri,
            'scope' => $scopeStr,
        ];
        if ($state !== null) {
            $params['state'] = $state;
        }
        if ($nonce !== null) {
            $params['nonce'] = $nonce;
        }
        if ($codeChallenge !== null) {
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = $codeChallengeMethod ?? 'S256';
        }
        $params = array_merge($params, $extraParams);

        return $this->authority . '/connect/authorize?' . http_build_query($params);
    }

    /**
     * Build an authorization URL with a freshly generated PKCE verifier.
     *
     * @param string|string[]|null $scope
     * @return array{url: string, verifier: string} Store `verifier` in the session
     *         and pass it back to {@see exchangeCode()}.
     */
    public function authorizeUrlWithPkce(
        string $redirectUri,
        string|array|null $scope = null,
        ?string $state = null,
        ?string $nonce = null,
    ): array {
        $verifier = self::base64UrlEncode(random_bytes(64));
        $challenge = self::base64UrlEncode(hash('sha256', $verifier, true));

        $url = $this->authorizeUrl(
            redirectUri: $redirectUri,
            scope: $scope,
            state: $state,
            nonce: $nonce,
            codeChallenge: $challenge,
            codeChallengeMethod: 'S256',
        );

        return ['url' => $url, 'verifier' => $verifier];
    }

    /**
     * Return the URL of the Signward privacy self-service center for the end user.
     *
     * Use this for "Manage your privacy" / "Withdraw consent" footer links. The
     * user must be logged in via Signward to access it. Defaults to
     * `<authority>/Auth/MyPrivacy`; override via {@see IdServerOptions::$webBaseUrl}.
     */
    public function getPrivacyCenterUrl(): string
    {
        $base = rtrim($this->options->webBaseUrl ?? $this->authority, '/');

        return $base . '/Auth/MyPrivacy';
    }

    // --- Token endpoint -------------------------------------------------------

    /**
     * Exchange an authorization code for tokens.
     */
    public function exchangeCode(
        string $code,
        string $redirectUri,
        ?string $codeVerifier = null,
    ): TokenResponse {
        $data = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'client_id' => $this->options->clientId,
        ];
        if ($this->options->clientSecret !== null) {
            $data['client_secret'] = $this->options->clientSecret;
        }
        if ($codeVerifier !== null) {
            $data['code_verifier'] = $codeVerifier;
        }

        return $this->postToken($data);
    }

    /**
     * Exchange a refresh token for a new access token.
     */
    public function refreshToken(string $refreshToken): TokenResponse
    {
        $data = [
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
            'client_id' => $this->options->clientId,
        ];
        if ($this->options->clientSecret !== null) {
            $data['client_secret'] = $this->options->clientSecret;
        }

        return $this->postToken($data);
    }

    /**
     * @param array<string, string> $data
     */
    private function postToken(array $data): TokenResponse
    {
        $discovery = $this->discovery();
        $endpoint = $discovery['token_endpoint'] ?? ($this->authority . '/connect/token');

        try {
            $resp = $this->doRequest('POST', $endpoint, ['form_params' => $data]);
        } catch (GuzzleException $exc) {
            throw new TokenExchangeException('network_error', $exc->getMessage(), 0);
        }

        $status = $resp->getStatusCode();
        $body = json_decode((string) $resp->getBody(), true);

        if ($status >= 400) {
            $payload = is_array($body) ? $body : [];

            throw new TokenExchangeException(
                is_string($payload['error'] ?? null) ? $payload['error'] : 'token_error',
                is_string($payload['error_description'] ?? null) ? $payload['error_description'] : null,
                $status,
            );
        }

        if (!is_array($body)) {
            throw new TokenExchangeException('invalid_response', 'Token endpoint returned non-JSON', $status);
        }

        return TokenResponse::fromArray($body);
    }

    // --- Userinfo -------------------------------------------------------------

    /**
     * Fetch the userinfo endpoint and return a {@see User}.
     */
    public function userinfo(string $accessToken): User
    {
        $discovery = $this->discovery();
        $endpoint = $discovery['userinfo_endpoint'] ?? ($this->authority . '/connect/userinfo');

        try {
            $resp = $this->doRequest('GET', $endpoint, [
                'headers' => ['Authorization' => 'Bearer ' . $accessToken],
            ]);
        } catch (GuzzleException $exc) {
            throw new UserInfoException('userinfo request failed: ' . $exc->getMessage(), 0, $exc);
        }

        if ($resp->getStatusCode() >= 400) {
            throw new UserInfoException('userinfo returned HTTP ' . $resp->getStatusCode());
        }

        $data = json_decode((string) $resp->getBody(), true);
        if (!is_array($data)) {
            throw new UserInfoException('userinfo returned non-JSON');
        }

        return User::fromClaims($data);
    }

    // --- Token validation -----------------------------------------------------

    /**
     * Validate a JWT locally using the server's JWKS and return the user.
     *
     * @param string      $token    The JWT to validate (access_token or id_token).
     * @param string|null $audience Expected audience claim. Defaults to
     *                              {@see IdServerOptions::$audience} or `idserver-api`.
     * @param int         $leeway   Clock-skew tolerance in seconds.
     *
     * @throws InvalidTokenException If the signature, issuer, audience, or expiry is invalid.
     */
    public function validateToken(string $token, ?string $audience = null, int $leeway = 10): User
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new InvalidTokenException('Malformed token: expected 3 segments');
        }

        $header = json_decode(self::base64UrlDecode($parts[0]), true);
        if (!is_array($header)) {
            throw new InvalidTokenException('Malformed token header');
        }
        $kid = isset($header['kid']) && is_string($header['kid']) ? $header['kid'] : null;
        $key = $this->getSigningKey($kid);

        $discovery = $this->discovery();
        $expectedIssuer = $this->options->issuer ?? ($discovery['issuer'] ?? $this->authority);
        $expectedAudience = $audience ?? $this->options->audience ?? 'idserver-api';

        JWT::$leeway = $leeway;
        try {
            $payload = JWT::decode($token, $key);
        } catch (\Throwable $exc) {
            throw new InvalidTokenException($exc->getMessage(), 0, $exc);
        }

        /** @var array<string, mixed> $claims */
        $claims = json_decode(json_encode($payload), true);

        // firebase/php-jwt validates exp/nbf/iat but NOT iss/aud — check them here.
        if (($claims['iss'] ?? null) !== $expectedIssuer) {
            throw new InvalidTokenException('Invalid token issuer');
        }
        if (!self::audienceMatches($claims['aud'] ?? null, $expectedAudience)) {
            throw new InvalidTokenException('Invalid token audience');
        }
        if (!isset($claims['exp']) || !isset($claims['iat'])) {
            throw new InvalidTokenException('Token missing required claims (exp, iat)');
        }

        return User::fromClaims($claims);
    }

    /**
     * Resolve the signing key for a given `kid` from the cached JWKS.
     */
    private function getSigningKey(?string $kid): Key
    {
        $jwks = $this->jwks();
        $keys = is_array($jwks['keys'] ?? null) ? $jwks['keys'] : [];
        if ($keys === []) {
            throw new InvalidTokenException('JWKS contains no keys');
        }

        $match = null;
        if ($kid !== null) {
            foreach ($keys as $candidate) {
                if (is_array($candidate) && ($candidate['kid'] ?? null) === $kid) {
                    $match = $candidate;
                    break;
                }
            }
        }
        if ($match === null) {
            // Fall back to the first key (single-key JWKS is the common case).
            $match = is_array($keys[0] ?? null) ? $keys[0] : null;
        }
        if (!is_array($match)) {
            throw new InvalidTokenException('No usable signing key in JWKS');
        }

        $kty = $match['kty'] ?? null;
        $alg = is_string($match['alg'] ?? null) ? $match['alg'] : ($kty === 'oct' ? 'HS256' : 'RS256');

        if ($kty === 'oct') {
            if (!is_string($match['k'] ?? null) || $match['k'] === '') {
                throw new InvalidTokenException('Symmetric JWK is missing the "k" parameter');
            }

            return new Key(self::base64UrlDecode($match['k']), $alg);
        }

        // Asymmetric (RSA / EC) — let firebase/php-jwt parse the JWK.
        try {
            $match['alg'] = $alg;

            return JWK::parseKey($match);
        } catch (\Throwable $exc) {
            throw new InvalidTokenException('Unsupported JWK: ' . $exc->getMessage(), 0, $exc);
        }
    }

    // --- Logout URL -----------------------------------------------------------

    /**
     * Build the end-session (logout) URL.
     */
    public function endSessionUrl(
        ?string $idTokenHint = null,
        ?string $postLogoutRedirectUri = null,
        ?string $state = null,
    ): string {
        $discovery = $this->discovery();
        $endpoint = $discovery['end_session_endpoint'] ?? ($this->authority . '/connect/endsession');

        $params = [];
        if ($idTokenHint !== null) {
            $params['id_token_hint'] = $idTokenHint;
        }
        if ($postLogoutRedirectUri !== null) {
            $params['post_logout_redirect_uri'] = $postLogoutRedirectUri;
        }
        if ($state !== null) {
            $params['state'] = $state;
        }

        if ($params === []) {
            return $endpoint;
        }

        return $endpoint . '?' . http_build_query($params);
    }

    // --- Helpers --------------------------------------------------------------

    /**
     * Perform an HTTP request, returning the response even on 4xx/5xx.
     *
     * Our own default client sets `http_errors=false`, but a caller-injected
     * client may leave Guzzle's default (`true`), which throws on error status.
     * Recover the response in that case so status-based handling stays uniform;
     * genuine transport failures still propagate as a {@see GuzzleException}.
     *
     * @param array<string, mixed> $options
     * @throws GuzzleException
     */
    private function doRequest(string $method, string $uri, array $options = []): ResponseInterface
    {
        try {
            return $this->http->request($method, $uri, $options);
        } catch (BadResponseException $exc) {
            return $exc->getResponse();
        }
    }

    /**
     * @param mixed $aud
     */
    private static function audienceMatches(mixed $aud, string $expected): bool
    {
        if (is_string($aud)) {
            return $aud === $expected;
        }
        if (is_array($aud)) {
            return in_array($expected, $aud, true);
        }

        return false;
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $input): string
    {
        $remainder = strlen($input) % 4;
        if ($remainder !== 0) {
            $input .= str_repeat('=', 4 - $remainder);
        }

        return (string) base64_decode(strtr($input, '-_', '+/'), true);
    }
}
