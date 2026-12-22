import { NextResponse } from 'next/server';
import { SESSION_COOKIE_NAME } from '../../../../lib/session';

interface LoginApiResponse {
  token: string;
  expiresAt: string;
  user: {
    sub: string;
    email: string;
    role: string;
    organizationId: string;
  };
  permissions: string[];
}

export async function POST(request: Request): Promise<NextResponse> {
  const apiUrl = process.env['SENTINEL_API_URL'] ?? 'http://localhost:8081';

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'invalid JSON body' }, { status: 400 });
  }

  try {
    const upstream = await fetch(apiUrl + '/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      cache: 'no-store',
    });

    const data = (await upstream.json()) as LoginApiResponse | { error?: string };
    if (!upstream.ok || !('token' in data)) {
      return NextResponse.json(data, { status: upstream.status });
    }

    const response = NextResponse.json({ user: data.user, permissions: data.permissions }, { status: 200 });
    response.cookies.set(SESSION_COOKIE_NAME, data.token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env['NODE_ENV'] === 'production',
      path: '/',
      expires: new Date(data.expiresAt),
    });
    return response;
  } catch {
    return NextResponse.json({ error: 'Unable to reach apps/api authentication endpoint' }, { status: 502 });
  }
}
