<?php

declare(strict_types=1);

namespace Signward\IdServer\Tests;

use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Signward\IdServer\Exceptions\InvalidTokenException;
use Signward\IdServer\Exceptions\TokenExchangeException;
use Signward\IdServer\IdServerClient;
use Signward\IdServer\IdServerOptions;

final class IdServerClientTest extends TestCase
{
    private const AUTHORITY = 'https://tenant.signward.com';
    private const ISSUER = 'https://tenant.signward.com';
    private const AUDIENCE = 'idserver-api';

    private string $hmacSecret;

    protected function setUp(): void
    {
        $this->hmacSecret = random_bytes(32);
    }

    private static function b64url(string $d): string
    {
        return rtrim(strtr(base64_encode($d), '+/', '-_'), '=');
    }

    private static function discoveryBody(): string
    {
        return (string) json_encode([
            'issuer' => self::ISSUER,
            'jwks_uri' => self::AUTHORITY . '/.well-known/jwks',
            'token_endpoint' => self::AUTHORITY . '/connect/token',
            'userinfo_endpoint' => self::AUTHORITY . '/connect/userinfo',
            'end_session_endpoint' => self::AUTHORITY . '/connect/endsession',
        ]);
    }

    private function hmacJwksBody(): string
    {
        return (string) json_encode([
            'keys' => [[
                'kty' => 'oct',
                'kid' => 'k1',
                'alg' => 'HS256',
                'k' => self::b64url($this->hmacSecret),
            ]],
        ]);
    }

    private function validClaims(): array
    {
        $now = time();

        return [
            'sub' => 'u-9',
            'email' => 'hs@signward.com',
            'roles' => ['admin'],
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'iat' => $now,
            'exp' => $now + 3600,
        ];
    }

    /**
     * @param Response[] $responses
     */
    private function client(array $responses): IdServerClient
    {
        $http = new Client(['handler' => HandlerStack::create(new MockHandler($responses))]);

        return new IdServerClient(
            new IdServerOptions(authority: self::AUTHORITY, clientId: 'my-app', audience: self::AUDIENCE),
            $http,
        );
    }

    /**
     * @param Response[] $extra
     */
    private function clientWithMetadata(array $extra = []): IdServerClient
    {
        return $this->client(array_merge(
            [new Response(200, [], self::discoveryBody()), new Response(200, [], $this->hmacJwksBody())],
            $extra,
        ));
    }

    public function testValidatesHs256Token(): void
    {
        $token = JWT::encode($this->validClaims(), $this->hmacSecret, 'HS256', 'k1');
        $user = $this->clientWithMetadata()->validateToken($token);

        self::assertSame('u-9', $user->userId);
        self::assertSame('hs@signward.com', $user->email);
        self::assertTrue($user->hasRole('admin'));
    }

    public function testValidatesRs256Token(): void
    {
        $rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($rsa);
        openssl_pkey_export($rsa, $priv);
        $det = openssl_pkey_get_details($rsa);

        $jwks = (string) json_encode(['keys' => [[
            'kty' => 'RSA', 'kid' => 'r1', 'alg' => 'RS256', 'use' => 'sig',
            'n' => self::b64url($det['rsa']['n']), 'e' => self::b64url($det['rsa']['e']),
        ]]]);

        $token = JWT::encode($this->validClaims(), $priv, 'RS256', 'r1');
        $client = $this->client([
            new Response(200, [], self::discoveryBody()),
            new Response(200, [], $jwks),
        ]);

        self::assertSame('u-9', $client->validateToken($token)->userId);
    }

    public function testRejectsWrongAudience(): void
    {
        $claims = ['aud' => 'other-api'] + $this->validClaims();
        $token = JWT::encode($claims, $this->hmacSecret, 'HS256', 'k1');

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('audience');
        $this->clientWithMetadata()->validateToken($token);
    }

    public function testRejectsWrongIssuer(): void
    {
        $claims = ['iss' => 'https://evil.example'] + $this->validClaims();
        $token = JWT::encode($claims, $this->hmacSecret, 'HS256', 'k1');

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('issuer');
        $this->clientWithMetadata()->validateToken($token);
    }

    public function testRejectsExpiredToken(): void
    {
        $now = time();
        $claims = ['iat' => $now - 7200, 'exp' => $now - 3600] + $this->validClaims();
        $token = JWT::encode($claims, $this->hmacSecret, 'HS256', 'k1');

        $this->expectException(InvalidTokenException::class);
        $this->clientWithMetadata()->validateToken($token);
    }

    public function testRejectsTamperedSignature(): void
    {
        $token = JWT::encode($this->validClaims(), $this->hmacSecret, 'HS256', 'k1');

        $this->expectException(InvalidTokenException::class);
        $this->clientWithMetadata()->validateToken($token . 'x');
    }

    public function testRejectsMalformedToken(): void
    {
        $this->expectException(InvalidTokenException::class);
        $this->clientWithMetadata()->validateToken('not-a-jwt');
    }

    public function testAuthorizeUrlWithPkce(): void
    {
        $pkce = $this->client([])->authorizeUrlWithPkce(redirectUri: 'https://app/cb', state: 'st');

        self::assertArrayHasKey('url', $pkce);
        self::assertArrayHasKey('verifier', $pkce);
        self::assertStringContainsString('response_type=code', $pkce['url']);
        self::assertStringContainsString('code_challenge=', $pkce['url']);
        self::assertStringContainsString('code_challenge_method=S256', $pkce['url']);
        self::assertGreaterThanOrEqual(43, strlen($pkce['verifier']));
        self::assertLessThanOrEqual(128, strlen($pkce['verifier']));
    }

    public function testExchangeCodeReturnsTokens(): void
    {
        $client = $this->clientWithMetadata([
            new Response(200, [], (string) json_encode([
                'access_token' => 'AT', 'token_type' => 'Bearer',
                'expires_in' => 3600, 'refresh_token' => 'RT', 'id_token' => 'IT',
            ])),
        ]);

        $tokens = $client->exchangeCode('the-code', 'https://app/cb', 'verifier');

        self::assertSame('AT', $tokens->accessToken);
        self::assertSame('RT', $tokens->refreshToken);
        self::assertSame(3600, $tokens->expiresIn);
    }

    public function testExchangeCodeMapsOauthError(): void
    {
        $client = $this->clientWithMetadata([
            new Response(400, [], (string) json_encode(['error' => 'invalid_grant', 'error_description' => 'bad code'])),
        ]);

        try {
            $client->exchangeCode('x', 'https://app/cb');
            self::fail('expected TokenExchangeException');
        } catch (TokenExchangeException $e) {
            self::assertSame('invalid_grant', $e->error);
            self::assertSame(400, $e->statusCode);
        }
    }

    public function testEndSessionUrl(): void
    {
        $url = $this->clientWithMetadata()->endSessionUrl(
            idTokenHint: 'IDT',
            postLogoutRedirectUri: 'https://app/',
        );

        self::assertStringContainsString('id_token_hint=IDT', $url);
        self::assertStringContainsString('post_logout_redirect_uri=', $url);
    }

    public function testPrivacyCenterUrl(): void
    {
        self::assertSame(
            self::AUTHORITY . '/Auth/MyPrivacy',
            $this->client([])->getPrivacyCenterUrl(),
        );
    }
}
