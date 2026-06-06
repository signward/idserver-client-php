<?php

declare(strict_types=1);

namespace Signward\IdServer\Tests;

use PHPUnit\Framework\TestCase;
use Signward\IdServer\Models\TokenResponse;

final class TokenResponseTest extends TestCase
{
    public function testFromArrayMapsAllFields(): void
    {
        $t = TokenResponse::fromArray([
            'access_token' => 'AT',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'refresh_token' => 'RT',
            'id_token' => 'IT',
            'scope' => 'openid profile',
        ]);

        self::assertSame('AT', $t->accessToken);
        self::assertSame('Bearer', $t->tokenType);
        self::assertSame(3600, $t->expiresIn);
        self::assertSame('RT', $t->refreshToken);
        self::assertSame('IT', $t->idToken);
        self::assertSame('openid profile', $t->scope);
    }

    public function testFromArrayDefaultsAndRawPayload(): void
    {
        $t = TokenResponse::fromArray(['access_token' => 'AT', 'custom' => 'x']);

        self::assertSame('Bearer', $t->tokenType);
        self::assertNull($t->expiresIn);
        self::assertNull($t->refreshToken);
        self::assertSame('x', $t->raw['custom']);
    }

    public function testExpiresInCoercedToInt(): void
    {
        $t = TokenResponse::fromArray(['access_token' => 'AT', 'expires_in' => '900']);
        self::assertSame(900, $t->expiresIn);
    }
}
