<?php

declare(strict_types=1);

namespace Signward\IdServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Signward\IdServer\Laravel\IdServerManager;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware `idserver.auth`: require an authenticated Signward session.
 *
 * Redirects browser requests to the login route; returns 401 for JSON/API requests.
 */
final class AuthenticateWithIdServer
{
    public function __construct(private readonly IdServerManager $manager)
    {
    }

    public function handle(Request $request, Closure $next): Response
    {
        if (!$this->manager->check()) {
            if ($request->expectsJson()) {
                abort(401, 'Unauthenticated');
            }

            return redirect()->route('idserver.login', ['returnTo' => $request->path()]);
        }

        return $next($request);
    }
}
