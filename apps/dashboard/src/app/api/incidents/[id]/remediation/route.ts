import { NextResponse } from 'next/server';
import { buildUpstreamAuthHeaders } from '../../../../../lib/session';

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function GET(_request: Request, context: RouteContext): Promise<NextResponse> {
  const apiUrl = process.env['SENTINEL_API_URL'] ?? 'http://localhost:8081';
  const headers = await buildUpstreamAuthHeaders(false);

  if (headers === null) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  const { id } = await context.params;

  try {
    const upstream = await fetch(apiUrl + '/v1/incidents/' + encodeURIComponent(id) + '/remediation', {
      method: 'GET',
      headers,
      cache: 'no-store',
    });

    const data = (await upstream.json()) as unknown;
    return NextResponse.json(data, { status: upstream.status });
  } catch {
    return NextResponse.json({ error: 'Unable to reach apps/api remediation endpoint' }, { status: 502 });
  }
}
