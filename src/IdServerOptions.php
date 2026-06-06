<?php

declare(strict_types=1);

namespace Signward\IdServer;

/**
 * Configuration for {@see IdServerClient}.
 */
final class IdServerOptions
{
    /**
     * @param string        $authority    Base URL of the IdServer instance, e.g. `https://mytenant.signward.com`.
     * @param string        $clientId     OIDC client identifier registered in IdServer.
     * @param string|null   $clientSecret OIDC client secret (for confidential clients).
     * @param string[]      $scopes       Default scopes requested when building an authorize URL.
     * @param string|null   $audience     Expected `aud` claim for validated tokens (default: `idserver-api`).
     * @param string|null   $issuer       Expected `iss` claim. If null, derived from the discovery document.
     * @param float         $timeout      HTTP request timeout in seconds.
     * @param bool          $verifySsl    Whether to verify the TLS certificate of the IdServer.
     * @param string|null   $webBaseUrl   Optional web base URL for {@see IdServerClient::getPrivacyCenterUrl()}.
     *                                    If null, the privacy center URL is derived from `authority`.
     */
    public function __construct(
        public readonly string $authority,
        public readonly string $clientId,
        public readonly ?string $clientSecret = null,
        public readonly array $scopes = ['openid', 'profile', 'email'],
        public readonly ?string $audience = null,
        public readonly ?string $issuer = null,
        public readonly float $timeout = 10.0,
        public readonly bool $verifySsl = true,
        public readonly ?string $webBaseUrl = null,
    ) {
    }
}
