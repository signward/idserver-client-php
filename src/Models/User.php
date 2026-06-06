<?php

declare(strict_types=1);

namespace Signward\IdServer\Models;

/**
 * Authenticated user extracted from an IdServer JWT or userinfo response.
 *
 * Built-in roles (`admin`, `member` …) live in {@see $roles}. Per-tenant custom
 * RBAC roles live in {@see $customRoles}.
 */
final class User
{
    /**
     * @param string|null          $userId      The `sub` claim.
     * @param string[]             $roles       Built-in roles.
     * @param string[]             $customRoles Per-tenant custom RBAC roles.
     * @param array<string, mixed> $claims      Raw JWT / userinfo payload.
     */
    public function __construct(
        public readonly ?string $userId = null,
        public readonly ?string $email = null,
        public readonly ?bool $emailVerified = null,
        public readonly ?string $name = null,
        public readonly ?string $givenName = null,
        public readonly ?string $familyName = null,
        public readonly ?string $tenantId = null,
        public readonly array $roles = [],
        public readonly array $customRoles = [],
        public readonly array $claims = [],
    ) {
    }

    /**
     * Build a User from a flat claims array (JWT payload or userinfo JSON).
     *
     * @param array<string, mixed> $claims
     */
    public static function fromClaims(array $claims): self
    {
        $name = $claims['name'] ?? null;
        if (!$name) {
            $given = $claims['given_name'] ?? null;
            $family = $claims['family_name'] ?? null;
            if ($given || $family) {
                $name = trim(implode(' ', array_filter([$given, $family])));
            }
        }

        return new self(
            userId: isset($claims['sub']) ? (string) $claims['sub'] : null,
            email: isset($claims['email']) ? (string) $claims['email'] : null,
            emailVerified: isset($claims['email_verified']) ? (bool) $claims['email_verified'] : null,
            name: $name !== null ? (string) $name : null,
            givenName: isset($claims['given_name']) ? (string) $claims['given_name'] : null,
            familyName: isset($claims['family_name']) ? (string) $claims['family_name'] : null,
            tenantId: isset($claims['tenant_id']) ? (string) $claims['tenant_id'] : null,
            roles: self::asList($claims['roles'] ?? null),
            customRoles: self::asList($claims['custom_roles'] ?? null),
            claims: $claims,
        );
    }

    /**
     * Check whether the user has a built-in role (case-insensitive).
     */
    public function hasRole(string $role): bool
    {
        return in_array(strtolower($role), array_map('strtolower', $this->roles), true);
    }

    /**
     * Check whether the user has a per-tenant custom RBAC role (case-insensitive).
     */
    public function hasCustomRole(string $role): bool
    {
        return in_array(strtolower($role), array_map('strtolower', $this->customRoles), true);
    }

    /**
     * Check whether the user has any of the listed roles.
     *
     * @param string[] $roles
     */
    public function hasAnyRole(array $roles, bool $includeCustom = true): bool
    {
        foreach ($roles as $role) {
            if ($this->hasRole($role) || ($includeCustom && $this->hasCustomRole($role))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether the user has all of the listed roles.
     *
     * @param string[] $roles
     */
    public function hasAllRoles(array $roles, bool $includeCustom = true): bool
    {
        foreach ($roles as $role) {
            if (!($this->hasRole($role) || ($includeCustom && $this->hasCustomRole($role)))) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param mixed $value
     * @return string[]
     */
    private static function asList(mixed $value): array
    {
        if ($value === null) {
            return [];
        }
        if (is_string($value)) {
            return [$value];
        }
        if (is_array($value)) {
            return array_values(array_map('strval', $value));
        }

        return [];
    }
}
