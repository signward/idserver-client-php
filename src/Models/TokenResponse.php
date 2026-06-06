<?php

declare(strict_types=1);

namespace Signward\IdServer\Models;

/**
 * OAuth2 / OIDC token response from `/connect/token`.
 */
final class TokenResponse
{
    /**
     * @param array<string, mixed> $raw The full, unmodified token endpoint payload.
     */
    public function __construct(
        public readonly string $accessToken,
        public readonly string $tokenType = 'Bearer',
        public readonly ?int $expiresIn = null,
        public readonly ?string $refreshToken = null,
        public readonly ?string $idToken = null,
        public readonly ?string $scope = null,
        public readonly array $raw = [],
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            accessToken: (string) ($data['access_token'] ?? ''),
            tokenType: (string) ($data['token_type'] ?? 'Bearer'),
            expiresIn: isset($data['expires_in']) ? (int) $data['expires_in'] : null,
            refreshToken: isset($data['refresh_token']) ? (string) $data['refresh_token'] : null,
            idToken: isset($data['id_token']) ? (string) $data['id_token'] : null,
            scope: isset($data['scope']) ? (string) $data['scope'] : null,
            raw: $data,
        );
    }
}
