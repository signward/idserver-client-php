<?php

declare(strict_types=1);

namespace Signward\IdServer\Exceptions;

/**
 * Raised when a token fails signature or claim validation.
 */
class InvalidTokenException extends IdServerException
{
}
