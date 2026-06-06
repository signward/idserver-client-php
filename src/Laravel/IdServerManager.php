<?php

declare(strict_types=1);

namespace Signward\IdServer\Laravel;

use Illuminate\Support\Arr;
use Signward\IdServer\IdServerClient;
use Signward\IdServer\Models\User;

/**
 * Laravel-facing facade target: wraps the {@see IdServerClient} and the session
 * glue (current user, tokens) for the bundled login flow.
 */
final class IdServerManager
{
    /** Session key under which tokens + claims are stored. */
    public const SESSION_KEY = '_idserver';

    /**
     * @param array<string, mixed> $config The resolved `config('idserver')` array.
     */
    public function __construct(
        private readonly IdServerClient $client,
        private readonly array $config,
    ) {
    }

    public function client(): IdServerClient
    {
        return $this->client;
    }

    /** Whether the current session holds an authenticated Signward user. */
    public function check(): bool
    {
        return is_array(session(self::SESSION_KEY));
    }

    /** The authenticated user from the session, or null. */
    public function user(): ?User
    {
        $state = session(self::SESSION_KEY);
        if (!is_array($state) || !isset($state['claims']) || !is_array($state['claims'])) {
            return null;
        }

        return User::fromClaims($state['claims']);
    }

    public function accessToken(): ?string
    {
        return $this->stateValue('access_token');
    }

    public function idToken(): ?string
    {
        return $this->stateValue('id_token');
    }

    public function refreshTokenValue(): ?string
    {
        return $this->stateValue('refresh_token');
    }

    /**
     * @param array<string, mixed> $state
     */
    public function storeSession(array $state): void
    {
        session()->put(self::SESSION_KEY, $state);
    }

    public function forget(): void
    {
        session()->forget(self::SESSION_KEY);
    }

    /**
     * Read a dot-notated value from the package config.
     */
    public function config(string $key, mixed $default = null): mixed
    {
        return Arr::get($this->config, $key, $default);
    }

    private function stateValue(string $key): ?string
    {
        $state = session(self::SESSION_KEY);
        $value = is_array($state) ? ($state[$key] ?? null) : null;

        return is_string($value) ? $value : null;
    }
}
