import { cookies } from 'next/headers';

export const SESSION_COOKIE_NAME = 'sentinel_session';

export type SentinelRole = 'viewer' | 'responder' | 'admin';

export interface DashboardUser {
  sub: string;
  email: string;
  role: SentinelRole;
  organizationId: string;
}

export interface SessionInfo {
  user: DashboardUser;
  permissions: string[];
}

export async function getSessionToken(): Promise<string | null> {
  const cookieStore = await cookies();
  const value = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  return value !== undefined && value.length > 0 ? value : null;
}

export async function buildUpstreamAuthHeaders(contentTypeJson = false): Promise<Record<string, string> | null> {
  const headers: Record<string, string> = {};
  if (contentTypeJson) {
    headers['Content-Type'] = 'application/json';
  }

  const sessionToken = await getSessionToken();
  if (sessionToken !== null) {
    headers['Authorization'] = 'Bearer ' + sessionToken;
    return headers;
  }

  if (process.env['SENTINEL_REQUIRE_AUTH'] === 'true') {
    return null;
  }

  const apiKey = process.env['SENTINEL_API_KEY'];
  if (apiKey !== undefined && apiKey.length > 0) {
    headers['x-sentinel-api-key'] = apiKey;
    return headers;
  }

  return null;
}

export async function fetchCurrentSession(): Promise<SessionInfo | null> {
  const token = await getSessionToken();
  if (token === null) {
    return null;
  }

  const apiUrl = process.env['SENTINEL_API_URL'] ?? 'http://localhost:8081';
  try {
    const response = await fetch(apiUrl + '/v1/auth/me', {
      headers: { Authorization: 'Bearer ' + token },
      cache: 'no-store',
    });
    if (!response.ok) {
      return null;
    }
    return (await response.json()) as SessionInfo;
  } catch {
    return null;
  }
}
