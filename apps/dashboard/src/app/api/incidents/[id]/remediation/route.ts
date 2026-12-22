import { NextResponse } from 'next/server';

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function GET(_request: Request, context: RouteContext): Promise<NextResponse> {
  const apiUrl = process.env['SENTINEL_API_URL'] ?? 'http://localhost:8081';
  const apiKey = process.env['SENTINEL_API_KEY'];

  if (apiKey === undefined) {
    return NextResponse.json({ error: 'SENTINEL_API_KEY is not configured on dashboard server' }, { status: 500 });
  }

  const { id } = await context.params;

  try {
    const upstream = await fetch(apiUrl + '/v1/incidents/' + encodeURIComponent(id) + '/remediation', {
      method: 'GET',
      headers: {
        'x-sentinel-api-key': apiKey,
      },
      cache: 'no-store',
    });

    const data = (await upstream.json()) as unknown;
    return NextResponse.json(data, { status: upstream.status });
  } catch {
    return NextResponse.json({ error: 'Unable to reach apps/api remediation endpoint' }, { status: 502 });
  }
}
