<?php

declare(strict_types=1);

namespace Musikhood\AuthClient\Tests\Security;

use Musikhood\AuthClient\Contract\PanelUserInterface;
use Musikhood\AuthClient\Contract\PanelUserRepositoryInterface;
use Musikhood\AuthClient\Jwt\JwtClaims;
use Musikhood\AuthClient\Security\UserMirrorSyncer;
use PHPUnit\Framework\TestCase;
use Ramsey\Uuid\Uuid;

/**
 * Audit S2 (2026-12): the JWT is SSO for every panel, its panel_roles are the roles of
 * the panel the user LOGGED IN on. The first contact must not turn them into this
 * panel's roles — they come only from /me (syncFromMe).
 */
final class UserMirrorSyncerBootstrapTest extends TestCase
{
    public function testFirstContactCreatesTheMirrorWithoutJwtPanelRoles(): void
    {
        $id = Uuid::uuid4();
        $created = $this->createMock(PanelUserInterface::class);

        $repository = $this->createMock(PanelUserRepositoryInterface::class);
        $repository->method('findById')->willReturn(null);
        $repository->expects(self::once())->method('createFromClaims')
            ->with($id, 'jan@example.com', 'Jan', [])
            ->willReturn($created);
        $repository->expects(self::once())->method('save')->with($created);

        $claims = new JwtClaims(
            userId: $id,
            email: 'jan@example.com',
            displayName: 'Jan',
            panelId: Uuid::uuid4()->toString(),
            panelName: 'editor',
            panelRoles: ['ADMIN', 'EDIT'],
            issuedAt: new \DateTimeImmutable(),
            expiresAt: new \DateTimeImmutable('+15 minutes'),
            tokenVersion: 1,
        );

        self::assertSame($created, (new UserMirrorSyncer($repository))->upsert($claims));
    }
}
