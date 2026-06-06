<?php

declare(strict_types=1);

namespace Signward\IdServer\Laravel\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \Signward\IdServer\IdServerClient client()
 * @method static bool check()
 * @method static \Signward\IdServer\Models\User|null user()
 * @method static string|null accessToken()
 * @method static string|null idToken()
 * @method static string|null refreshTokenValue()
 * @method static void storeSession(array $state)
 * @method static void forget()
 * @method static mixed config(string $key, mixed $default = null)
 *
 * @see \Signward\IdServer\Laravel\IdServerManager
 */
final class IdServer extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'idserver';
    }
}
