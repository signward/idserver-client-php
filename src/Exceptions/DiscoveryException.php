<?php

declare(strict_types=1);

namespace Signward\IdServer\Exceptions;

/**
 * Raised when the OIDC discovery document or JWKS cannot be fetched.
 */
class DiscoveryException extends IdServerException
{
}
