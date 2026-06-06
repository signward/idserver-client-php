<?php

declare(strict_types=1);

namespace Signward\IdServer\Exceptions;

/**
 * Raised when an authorization code / refresh token exchange fails.
 */
class TokenExchangeException extends IdServerException
{
    public function __construct(
        /** The OAuth2 `error` code from the server (e.g. `invalid_grant`). */
        public readonly string $error,
        /** The human-readable `error_description` from the server, if any. */
        public readonly ?string $description,
        /** The HTTP status code returned by the token endpoint. */
        public readonly int $statusCode,
    ) {
        parent::__construct($description !== null ? "{$error}: {$description}" : $error);
    }
}
