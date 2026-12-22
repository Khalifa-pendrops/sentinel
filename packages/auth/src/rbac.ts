export type SentinelRole = 'viewer' | 'responder' | 'admin';

export type SentinelPermission =
  | 'events:read'
  | 'incidents:read'
  | 'telemetry:read'
  | 'remediation:read'
  | 'incidents:investigate'
  | 'admin:manage';

const ROLE_PERMISSIONS: Record<SentinelRole, ReadonlyArray<SentinelPermission>> = {
  viewer: ['events:read', 'incidents:read', 'telemetry:read', 'remediation:read'],
  responder: ['events:read', 'incidents:read', 'telemetry:read', 'remediation:read', 'incidents:investigate'],
  admin: [
    'events:read',
    'incidents:read',
    'telemetry:read',
    'remediation:read',
    'incidents:investigate',
    'admin:manage',
  ],
};

export function isSentinelRole(value: unknown): value is SentinelRole {
  return value === 'viewer' || value === 'responder' || value === 'admin';
}

export function getPermissionsForRole(role: SentinelRole): ReadonlyArray<SentinelPermission> {
  return ROLE_PERMISSIONS[role];
}

export function hasPermission(role: SentinelRole, permission: SentinelPermission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}
