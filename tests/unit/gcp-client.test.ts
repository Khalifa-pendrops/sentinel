import { describe, expect, it, vi } from 'vitest';
import { GcpLoggingClient, GcpPollingService } from '../../connectors/gcp/src/index.js';

describe('GcpLoggingClient', () => {
  it('throws error when accessToken is missing', async () => {
    delete process.env['GOOGLE_OAUTH_ACCESS_TOKEN'];
    const client = new GcpLoggingClient({ projectId: 'testbox-3cc16' });

    await expect(client.fetchAuditLogs({ filter: 'logName:"cloudaudit.googleapis.com"' })).rejects.toThrow(
      'GCP authentication token missing',
    );
  });

  it('handles 401 Unauthorized error', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        status: 401,
        ok: false,
      }),
    );

    const client = new GcpLoggingClient({ projectId: 'testbox-3cc16', accessToken: 'expired-token' });

    await expect(client.fetchAuditLogs({ filter: 'some-filter' })).rejects.toThrow('GCP 401 Unauthorized');
    vi.unstubAllGlobals();
  });

  it('handles 403 Forbidden error and informs about roles/logging.viewer', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        status: 403,
        ok: false,
        text: () => Promise.resolve('Caller does not have required permission'),
      }),
    );

    const client = new GcpLoggingClient({ projectId: 'testbox-3cc16', accessToken: 'valid-token' });

    await expect(client.fetchAuditLogs({ filter: 'some-filter' })).rejects.toThrow(
      'lacks logging.viewer role on testbox-3cc16',
    );
    vi.unstubAllGlobals();
  });

  it('fetches entries and nextPageToken successfully on 200 OK', async () => {
    const mockEntries = [
      {
        insertId: '1',
        timestamp: '2026-11-27T10:00:00.000Z',
        protoPayload: { methodName: 'SetIamPolicy' },
      },
    ];

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        status: 200,
        ok: true,
        json: () => Promise.resolve({ entries: mockEntries, nextPageToken: 'next_page_123' }),
      }),
    );

    const client = new GcpLoggingClient({ projectId: 'testbox-3cc16', accessToken: 'valid-token' });
    const result = await client.fetchAuditLogs({ filter: 'some-filter' });

    expect(result.entries).toHaveLength(1);
    expect(result.entries[0]?.insertId).toBe('1');
    expect(result.nextPageToken).toBe('next_page_123');
    vi.unstubAllGlobals();
  });

  it('checks permission health successfully', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        status: 200,
        ok: true,
        json: () => Promise.resolve({ entries: [] }),
      }),
    );

    const client = new GcpLoggingClient({ projectId: 'testbox-3cc16', accessToken: 'valid-token' });
    const health = await client.checkPermissionHealth();

    expect(health.ok).toBe(true);
    vi.unstubAllGlobals();
  });
});

describe('GcpPollingService', () => {
  it('polls, normalizes, forwards, and updates cursor timestamp', async () => {
    const mockEntries = [
      {
        insertId: 'entry-1',
        timestamp: '2026-11-27T10:00:00.000Z',
        protoPayload: {
          serviceName: 'iam.googleapis.com',
          methodName: 'SetIamPolicy',
          authenticationInfo: { principalEmail: 'admin@company.com' },
        },
      },
      {
        insertId: 'entry-2',
        timestamp: '2026-11-27T10:05:00.000Z',
        protoPayload: {
          serviceName: 'apikeys.googleapis.com',
          methodName: 'CreateApiKey',
          authenticationInfo: { principalEmail: 'admin@company.com' },
        },
      },
    ];

    // Mock GCP logging API fetch
    const fetchSpy = vi.fn().mockImplementation((url: string) => {
      if (url.includes('logging.googleapis.com')) {
        return Promise.resolve({
          status: 200,
          ok: true,
          json: () => Promise.resolve({ entries: mockEntries }),
        });
      }
      if (url.includes('/v1/events')) {
        return Promise.resolve({
          status: 202,
          ok: true,
        });
      }
      return Promise.reject(new Error('unmatched url'));
    });

    vi.stubGlobal('fetch', fetchSpy);

    const service = new GcpPollingService({
      projectId: 'testbox-3cc16',
      apiKey: 'test-api-key',
      accessToken: 'valid-token',
      ingestionUrl: 'http://localhost:8080',
    });

    service.setCursor(new Date('2026-11-27T09:00:00.000Z'));
    const initialCursor = service.getCursor();
    const result = await service.pollOnce();

    expect(result.fetched).toBe(2);
    expect(result.forwarded).toBe(2);
    expect(service.getCursor().getTime()).toBeGreaterThan(initialCursor.getTime());
    // Cursor advanced past entry-2 (2026-11-27T10:05:00.000Z + 1ms)
    expect(service.getCursor().toISOString()).toBe('2026-11-27T10:05:00.001Z');

    vi.unstubAllGlobals();
  });
});
