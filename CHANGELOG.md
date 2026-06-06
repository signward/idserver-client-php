# Changelog — signward/idserver-client (PHP)

All notable changes to the PHP SDK are documented in this file.

## [1.0.0] — 2026-06-06

First public release. OIDC authentication client for Laravel and other PHP apps.

### Features
- OIDC Authorization Code flow with PKCE
- Local JWT validation via the server's JWKS (HS256 + RS256), with discovery + JWKS caching
- Manual `iss` / `aud` enforcement on top of `exp` / `nbf` / `iat` (firebase/php-jwt validates the latter only)
- Typed `User` model with built-in and per-tenant custom roles
- Token exchange, refresh, userinfo, and end-session URL helpers
- First-class **Laravel** integration: auto-discovered service provider, publishable config, `idserver.auth` / `idserver.role` middleware, bundled login/callback/logout routes, and an `IdServer` facade
- Works with any caller-injected PSR-18 / Guzzle client
- MIT licensed

### Requirements
- PHP 8.1+
- guzzlehttp/guzzle ^7.5, firebase/php-jwt ^7.0
- Laravel 10 / 11 / 12 (optional, for the framework integration)
