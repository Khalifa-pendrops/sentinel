import { createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { isSentinelRole, type SentinelRole } from './rbac.js';

const SCRYPT_KEY_LENGTH = 64;
const DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60;

export interface SessionPayload {
  sub: string;
  email: string;
  role: SentinelRole;
  organizationId: string;
  iat: number;
  exp: number;
}

export interface DashboardUserRecord {
  sub: string;
  email: string;
  passwordHash: string;
  role: SentinelRole;
  organizationId: string;
}

export interface SignSessionOptions {
  ttlSeconds?: number;
  nowSeconds?: number;
}

function toBase64Url(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

function fromBase64Url(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function computeSignature(encodedPayload: string, secret: string): Buffer {
  return createHmac('sha256', secret).update(encodedPayload).digest();
}

export function hashPassword(password: string, saltHex?: string): string {
  const salt = saltHex ?? randomBytes(16).toString('hex');
  const derived = scryptSync(password, salt, SCRYPT_KEY_LENGTH).toString('hex');
  return 'scrypt$' + salt + '$' + derived;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const salt = parts[1];
  const expectedHex = parts[2];
  if (salt === undefined || expectedHex === undefined || salt.length === 0 || expectedHex.length === 0) {
    return false;
  }
  try {
    const derived = scryptSync(password, salt, SCRYPT_KEY_LENGTH);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) {
      return false;
    }
    return timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function signSessionToken(
  user: { sub: string; email: string; role: SentinelRole; organizationId: string },
  secret: string,
  options?: SignSessionOptions,
): { token: string; payload: SessionPayload } {
  if (secret.trim().length === 0) {
    throw new Error('session signing secret must be non-empty');
  }

  const nowSeconds = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttlSeconds = options?.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS;
  const payload: SessionPayload = {
    sub: user.sub,
    email: user.email,
    role: user.role,
    organizationId: user.organizationId,
    iat: nowSeconds,
    exp: nowSeconds + ttlSeconds,
  };

  const encodedPayload = toBase64Url(JSON.stringify(payload));
  const signature = computeSignature(encodedPayload, secret).toString('base64url');
  return { token: encodedPayload + '.' + signature, payload };
}

export function verifySessionToken(
  token: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): SessionPayload | null {
  if (secret.trim().length === 0) {
    return null;
  }

  const parts = token.split('.');
  if (parts.length !== 2) {
    return null;
  }

  const encodedPayload = parts[0];
  const providedSig = parts[1];
  if (encodedPayload === undefined || providedSig === undefined || encodedPayload.length === 0 || providedSig.length === 0) {
    return null;
  }

  const expectedSigBuf = computeSignature(encodedPayload, secret);
  let providedSigBuf: Buffer;
  try {
    providedSigBuf = Buffer.from(providedSig, 'base64url');
  } catch {
    return null;
  }

  if (expectedSigBuf.length !== providedSigBuf.length || !timingSafeEqual(expectedSigBuf, providedSigBuf)) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(fromBase64Url(encodedPayload));
  } catch {
    return null;
  }

  if (typeof parsed !== 'object' || parsed === null) {
    return null;
  }

  const record = parsed as Record<string, unknown>;
  const sub = record['sub'];
  const email = record['email'];
  const role = record['role'];
  const organizationId = record['organizationId'];
  const iat = record['iat'];
  const exp = record['exp'];

  if (
    typeof sub !== 'string' ||
    sub.trim().length === 0 ||
    typeof email !== 'string' ||
    email.trim().length === 0 ||
    !isSentinelRole(role) ||
    typeof organizationId !== 'string' ||
    organizationId.trim().length === 0 ||
    typeof iat !== 'number' ||
    typeof exp !== 'number'
  ) {
    return null;
  }

  if (exp <= nowSeconds) {
    return null;
  }

  return { sub, email, role, organizationId, iat, exp };
}

export function parseDashboardUsers(rawJson: string | undefined): DashboardUserRecord[] {
  if (rawJson === undefined || rawJson.trim().length === 0) {
    return [];
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return [];
  }

  if (!Array.isArray(parsed)) {
    return [];
  }

  const users: DashboardUserRecord[] = [];
  for (let i = 0; i < parsed.length; i += 1) {
    const entry = parsed[i];
    if (typeof entry !== 'object' || entry === null) {
      continue;
    }
    const record = entry as Record<string, unknown>;
    const email = record['email'];
    const passwordHash = record['passwordHash'];
    const role = record['role'];
    const organizationId = record['organizationId'];
    const sub = typeof record['sub'] === 'string' && record['sub'].trim().length > 0 ? record['sub'] : 'user_' + String(i + 1);

    if (
      typeof email !== 'string' ||
      email.trim().length === 0 ||
      typeof passwordHash !== 'string' ||
      !passwordHash.startsWith('scrypt$') ||
      !isSentinelRole(role) ||
      typeof organizationId !== 'string' ||
      organizationId.trim().length === 0
    ) {
      continue;
    }

    users.push({
      sub,
      email: email.trim().toLowerCase(),
      passwordHash,
      role,
      organizationId: organizationId.trim(),
    });
  }

  return users;
}

export function authenticateDashboardUser(
  users: DashboardUserRecord[],
  email: string,
  password: string,
): DashboardUserRecord | null {
  const normalizedEmail = email.trim().toLowerCase();
  const user = users.find((candidate) => candidate.email === normalizedEmail);
  if (user === undefined) {
    return null;
  }
  if (!verifyPassword(password, user.passwordHash)) {
    return null;
  }
  return user;
}
