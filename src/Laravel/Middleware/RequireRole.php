<?php

declare(strict_types=1);

namespace Signward\IdServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Signward\IdServer\Laravel\IdServerManager;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware `idserver.role`: require the authenticated user to hold at
 * least one of the listed roles, e.g. `idserver.role:admin,editor`. Built-in and
 * per-tenant custom roles both count.
 */
final class RequireRole
{
    public function __construct(private readonly IdServerManager $manager)
    {
    }

    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $user = $this->manager->user();

        if ($user === null) {
            if ($request->expectsJson()) {
                abort(401, 'Unauthenticated');
            }

            return redirect()->route('idserver.login', ['returnTo' => $request->path()]);
        }

        if ($roles !== [] && !$user->hasAnyRole($roles)) {
            abort(403, 'Insufficient role');
        }

        return $next($request);
    }
}
