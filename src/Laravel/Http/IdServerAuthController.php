<?php

declare(strict_types=1);

namespace Signward\IdServer\Laravel\Http;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Signward\IdServer\Exceptions\IdServerException;
use Signward\IdServer\IdServerClient;
use Signward\IdServer\Laravel\IdServerManager;

/**
 * Bundled login / callback / logout endpoints for the OIDC Authorization Code
 * (+ PKCE) flow. Registered by {@see \Signward\IdServer\Laravel\IdServerServiceProvider}.
 */
final class IdServerAuthController extends Controller
{
    public function __construct(
        private readonly IdServerClient $client,
        private readonly IdServerManager $manager,
    ) {
    }

    public function login(Request $request): RedirectResponse
    {
        $returnTo = (string) $request->query('returnTo', $this->manager->config('redirects.after_login', '/'));

        $pkce = $this->client->authorizeUrlWithPkce(
            redirectUri: $this->callbackUrl(),
            scope: $this->manager->config('scopes'),
            state: $returnTo,
        );

        $request->session()->put('_idserver_pkce', $pkce['verifier']);
        $request->session()->put('_idserver_state', $returnTo);

        return redirect()->away($pkce['url']);
    }

    public function callback(Request $request): RedirectResponse
    {
        if ($request->query('error') !== null) {
            abort(400, 'OIDC callback error: ' . (string) $request->query('error'));
        }

        $code = $request->query('code');
        if (!is_string($code) || $code === '') {
            abort(400, 'OIDC callback is missing the authorization code');
        }

        $expectedState = $request->session()->pull('_idserver_state');
        if ($expectedState !== null && $request->query('state') !== $expectedState) {
            abort(400, 'OIDC state mismatch');
        }

        $verifier = $request->session()->pull('_idserver_pkce');

        try {
            $tokens = $this->client->exchangeCode(
                $code,
                $this->callbackUrl(),
                is_string($verifier) ? $verifier : null,
            );
            $user = $this->client->validateToken($tokens->accessToken);
        } catch (IdServerException $exc) {
            abort(400, 'Login failed: ' . $exc->getMessage());
        }

        // Rotate the session id on privilege change (session-fixation defence).
        $request->session()->regenerate();
        $this->manager->storeSession([
            'access_token' => $tokens->accessToken,
            'refresh_token' => $tokens->refreshToken,
            'id_token' => $tokens->idToken,
            'claims' => $user->claims,
        ]);

        $target = is_string($expectedState) && $expectedState !== ''
            ? $expectedState
            : (string) $this->manager->config('redirects.after_login', '/');

        return redirect()->to($target);
    }

    public function logout(Request $request): RedirectResponse
    {
        $idToken = $this->manager->idToken();
        $this->manager->forget();
        $request->session()->regenerate();

        $postLogout = url((string) $this->manager->config('redirects.after_logout', '/'));

        try {
            $url = $this->client->endSessionUrl(
                idTokenHint: $idToken,
                postLogoutRedirectUri: $postLogout,
            );
        } catch (IdServerException) {
            // Fall back to a local logout if discovery fails.
            return redirect()->to($postLogout);
        }

        return redirect()->away($url);
    }

    private function callbackUrl(): string
    {
        $prefix = trim((string) $this->manager->config('routes.prefix', 'auth/idserver'), '/');

        return url($prefix . '/callback');
    }
}
