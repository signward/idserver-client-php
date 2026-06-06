<?php

declare(strict_types=1);

namespace Signward\IdServer\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Signward\IdServer\IdServerClient;
use Signward\IdServer\IdServerOptions;
use Signward\IdServer\Laravel\Http\IdServerAuthController;
use Signward\IdServer\Laravel\Middleware\AuthenticateWithIdServer;
use Signward\IdServer\Laravel\Middleware\RequireRole;

final class IdServerServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/idserver.php', 'idserver');

        $this->app->singleton(IdServerClient::class, function (Application $app): IdServerClient {
            /** @var array<string, mixed> $config */
            $config = $app['config']['idserver'] ?? [];

            return new IdServerClient(new IdServerOptions(
                authority: (string) ($config['authority'] ?? ''),
                clientId: (string) ($config['client_id'] ?? ''),
                clientSecret: $config['client_secret'] ?? null,
                scopes: $config['scopes'] ?? ['openid', 'profile', 'email'],
                audience: $config['audience'] ?? null,
                verifySsl: (bool) ($config['verify_ssl'] ?? true),
                webBaseUrl: $config['web_base_url'] ?? null,
            ));
        });

        $this->app->singleton(IdServerManager::class, function (Application $app): IdServerManager {
            return new IdServerManager(
                $app->make(IdServerClient::class),
                $app['config']['idserver'] ?? [],
            );
        });
        $this->app->alias(IdServerManager::class, 'idserver');
    }

    public function boot(): void
    {
        /** @var Router $router */
        $router = $this->app['router'];
        $router->aliasMiddleware('idserver.auth', AuthenticateWithIdServer::class);
        $router->aliasMiddleware('idserver.role', RequireRole::class);

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../../config/idserver.php' => $this->app->configPath('idserver.php'),
            ], 'idserver-config');
        }

        $this->registerRoutes($router);
    }

    private function registerRoutes(Router $router): void
    {
        /** @var array<string, mixed> $routes */
        $routes = $this->app['config']['idserver']['routes'] ?? [];
        if (($routes['enabled'] ?? true) !== true) {
            return;
        }

        $router->group([
            'prefix' => $routes['prefix'] ?? 'auth/idserver',
            'middleware' => $routes['middleware'] ?? ['web'],
        ], function (Router $router): void {
            $router->get('login', [IdServerAuthController::class, 'login'])->name('idserver.login');
            $router->get('callback', [IdServerAuthController::class, 'callback'])->name('idserver.callback');
            $router->match(['get', 'post'], 'logout', [IdServerAuthController::class, 'logout'])->name('idserver.logout');
        });
    }
}
