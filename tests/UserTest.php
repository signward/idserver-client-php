<?php

declare(strict_types=1);

namespace Signward\IdServer\Tests;

use PHPUnit\Framework\TestCase;
use Signward\IdServer\Models\User;

final class UserTest extends TestCase
{
    public function testFromClaimsMapsStandardFields(): void
    {
        $u = User::fromClaims([
            'sub' => 'user-123',
            'email' => 'a@b.com',
            'email_verified' => true,
            'tenant_id' => 't-1',
            'roles' => ['admin', 'member'],
        ]);

        self::assertSame('user-123', $u->userId);
        self::assertSame('a@b.com', $u->email);
        self::assertTrue($u->emailVerified);
        self::assertSame('t-1', $u->tenantId);
        self::assertSame(['admin', 'member'], $u->roles);
    }

    public function testNameIsComposedFromGivenAndFamilyWhenAbsent(): void
    {
        $u = User::fromClaims(['given_name' => 'Ada', 'family_name' => 'Lovelace']);
        self::assertSame('Ada Lovelace', $u->name);
    }

    public function testExplicitNameWins(): void
    {
        $u = User::fromClaims(['name' => 'Ada L.', 'given_name' => 'Ada', 'family_name' => 'Lovelace']);
        self::assertSame('Ada L.', $u->name);
    }

    public function testScalarRoleClaimCoercedToList(): void
    {
        $u = User::fromClaims(['custom_roles' => 'billing']);
        self::assertSame(['billing'], $u->customRoles);
    }

    public function testRoleHelpersAreCaseInsensitive(): void
    {
        $u = User::fromClaims(['roles' => ['Admin']]);
        self::assertTrue($u->hasRole('admin'));
        self::assertTrue($u->hasRole('ADMIN'));
        self::assertFalse($u->hasRole('member'));
    }

    public function testHasAnyRoleIncludesCustomByDefault(): void
    {
        $u = User::fromClaims(['roles' => ['member'], 'custom_roles' => ['billing']]);
        self::assertTrue($u->hasAnyRole(['nope', 'member']));
        self::assertTrue($u->hasAnyRole(['billing']));
        self::assertFalse($u->hasAnyRole(['ghost']));
    }

    public function testHasAnyRoleCanExcludeCustom(): void
    {
        $u = User::fromClaims(['custom_roles' => ['billing']]);
        self::assertFalse($u->hasAnyRole(['billing'], includeCustom: false));
    }

    public function testHasAllRoles(): void
    {
        $u = User::fromClaims(['roles' => ['admin', 'member']]);
        self::assertTrue($u->hasAllRoles(['admin', 'member']));
        self::assertFalse($u->hasAllRoles(['admin', 'ghost']));
    }

    public function testEmptyClaimsYieldNulls(): void
    {
        $u = User::fromClaims([]);
        self::assertNull($u->userId);
        self::assertNull($u->email);
        self::assertSame([], $u->roles);
        self::assertSame([], $u->customRoles);
    }

    public function testRawClaimsArePreserved(): void
    {
        $u = User::fromClaims(['sub' => 'x', 'arbitrary' => 'value']);
        self::assertSame('value', $u->claims['arbitrary']);
    }
}
