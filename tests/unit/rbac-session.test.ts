import { describe, expect, it } from 'vitest';
import {
  authenticateDashboardUser,
  getPermissionsForRole,
  hashPassword,
  hasPermission,
  parseDashboardUsers,
  signSessionToken,
  verifyPassword,
  verifySessionToken,
} from '../../packages/auth/src/index.js';

describe('RBAC permissions', () => {
  it('enforces least-privilege permissions for viewer, responder, and admin', () => {
    expect(hasPermission('viewer', 'events:read')).toBe(true);
    expect(hasPermission('viewer', 'incidents:read')).toBe(true);
    expect(hasPermission('viewer', 'remediation:read')).toBe(true);
    expect(hasPermission('viewer', 'telemetry:read')).toBe(true);
    expect(hasPermission('viewer', 'incidents:investigate')).toBe(false);
    expect(hasPermission('viewer', 'admin:manage')).toBe(false);

    expect(hasPermission('responder', 'incidents:investigate')).toBe(true);
    expect(hasPermission('responder', 'admin:manage')).toBe(false);

    expect(hasPermission('admin', 'incidents:investigate')).toBe(true);
    expect(hasPermission('admin', 'admin:manage')).toBe(true);
    expect(getPermissionsForRole('admin')).toHaveLength(6);
  });
});

describe('scrypt password hashing', () => {
  it('hashes and verifies passwords with unique random salts', () => {
    const hashA = hashPassword('strong-secret-password');
    const hashB = hashPassword('strong-secret-password');

    expect(hashA).not.toBe(hashB);
    expect(hashA.startsWith('scrypt$')).toBe(true);
    expect(verifyPassword('strong-secret-password', hashA)).toBe(true);
    expect(verifyPassword('wrong-password', hashA)).toBe(false);
    expect(verifyPassword('strong-secret-password', 'plaintext')).toBe(false);
  });
});

describe('signed session tokens', () => {
  const secret = 'test-signing-secret-123456';
  const user = {
    sub: 'user_1',
    email: 'analyst@sentinel.internal',
    role: 'responder' as const,
    organizationId: 'org_1',
  };

  it('round-trips valid tokens and rejects tampering, wrong secret, and expiration', () => {
    const now = 1_700_000_000;
    const { token } = signSessionToken(user, secret, { nowSeconds: now, ttlSeconds: 3600 });

    const verified = verifySessionToken(token, secret, now + 60);
    expect(verified).not.toBeNull();
    expect(verified?.email).toBe('analyst@sentinel.internal');
    expect(verified?.role).toBe('responder');
    expect(verified?.organizationId).toBe('org_1');

    // Wrong secret
    expect(verifySessionToken(token, 'other-secret', now + 60)).toBeNull();

    // Expired
    expect(verifySessionToken(token, secret, now + 3601)).toBeNull();

    // Tampered payload
    const parts = token.split('.');
    const tamperedPayload = Buffer.from(
      JSON.stringify({ ...verified, role: 'admin' }),
    ).toString('base64url');
    expect(verifySessionToken(tamperedPayload + '.' + (parts[1] ?? ''), secret, now + 60)).toBeNull();
  });

  it('parses configured dashboard users and authenticates case-insensitively', () => {
    const passwordHash = hashPassword('correct-horse-battery');
    const raw = JSON.stringify([
      {
        sub: 'u_admin',
        email: 'Admin@Sentinel.Internal',
        passwordHash,
        role: 'admin',
        organizationId: 'org_alpha',
      },
      {
        email: 'bad@sentinel.internal',
        passwordHash: 'not-hashed',
        role: 'viewer',
        organizationId: 'org_alpha',
      },
    ]);

    const users = parseDashboardUsers(raw);
    expect(users).toHaveLength(1);
    expect(authenticateDashboardUser(users, 'admin@sentinel.internal', 'correct-horse-battery')?.role).toBe('admin');
    expect(authenticateDashboardUser(users, 'admin@sentinel.internal', 'wrong')).toBeNull();
    expect(authenticateDashboardUser(users, 'missing@sentinel.internal', 'correct-horse-battery')).toBeNull();
  });
});
