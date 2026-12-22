import { NextResponse } from 'next/server';
import { buildUpstreamAuthHeaders } from '../../../../../lib/session';

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function POST(request: Request, context: RouteContext): Promise<NextResponse> {
  const apiUrl = process.env['SENTINEL_API_URL'] ?? 'http://localhost:8081';
  const headers = await buildUpstreamAuthHeaders(true);

  if (headers === null) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'invalid JSON body' }, { status: 400 });
  }

  const { id } = await context.params;

  try {
    const upstream = await fetch(apiUrl + '/v1/incidents/' + encodeURIComponent(id) + '/investigate', {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      cache: 'no-store',
    });

    const data = (await upstream.json()) as unknown;
    return NextResponse.json(data, { status: upstream.status });
  } catch {
    return NextResponse.json({ error: 'Unable to reach apps/api investigator endpoint' }, { status: 502 });
  }
}
