<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Client credentials
    |--------------------------------------------------------------------------
    | Register an OIDC client in your Signward tenant and put its values here.
    */
    'authority' => env('IDSERVER_AUTHORITY'),
    'client_id' => env('IDSERVER_CLIENT_ID'),
    'client_secret' => env('IDSERVER_CLIENT_SECRET'),

    'scopes' => ['openid', 'profile', 'email', 'roles'],

    // Expected `aud` claim on validated access tokens (null → "idserver-api").
    'audience' => env('IDSERVER_AUDIENCE'),

    // Override only if your web frontend is on a different host than the API.
    'web_base_url' => env('IDSERVER_WEB_BASE_URL'),

    'verify_ssl' => (bool) env('IDSERVER_VERIFY_SSL', true),

    /*
    |--------------------------------------------------------------------------
    | Bundled login / callback / logout routes
    |--------------------------------------------------------------------------
    | The package registers GET {prefix}/login, GET {prefix}/callback and
    | GET|POST {prefix}/logout. Set "enabled" => false to wire your own.
    */
    'routes' => [
        'enabled' => true,
        'prefix' => 'auth/idserver',
        'middleware' => ['web'],
    ],

    'redirects' => [
        'after_login' => '/',
        'after_logout' => '/',
    ],
];
