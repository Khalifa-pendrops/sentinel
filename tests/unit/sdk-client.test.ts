import { EventEmitter } from 'node:events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import { SentinelClient } from '../../packages/sdk-node/src/client.js';

const config = {
  apiKey: 'sk_test',
  applicationId: 'test-app',
  environment: 'test',
  ingestionUrl: 'http://ingestion.test',
  batchSize: 1,
  maxRetries: 0,
  flushIntervalMs: 60000,
};

function firstRequest(fetchMock: Mock): { events: Array<Record<string, unknown>>; signal: unknown } {
  const call = fetchMock.mock.calls[0] as [string, { body: string; signal: unknown }] | undefined;
  if (call === undefined) {
    throw new Error('fetch was not called');
  }
  return { events: JSON.parse(call[1].body) as Array<Record<string, unknown>>, signal: call[1].signal };
}

beforeEach(() => {
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('SentinelClient delivery', () => {
  it('sends events without an organization id or an ingestion timestamp', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ status: 202 });
    vi.stubGlobal('fetch', fetchMock);
    const client = new SentinelClient(config);

    client.securityEvent({ type: 'sensitive_action', action: 'export', outcome: 'success' });
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    const { events } = firstRequest(fetchMock);
    expect(events).toHaveLength(1);
    expect(events[0]).not.toHaveProperty('organizationId');
    expect(events[0]).not.toHaveProperty('ingestionTimestamp');
    expect(events[0]?.['source']).toEqual({ type: 'application', integrationId: 'test-app' });
    client.close();
  });

  it('passes an abort signal so a hung request cannot block delivery forever', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ status: 202 });
    vi.stubGlobal('fetch', fetchMock);
    const client = new SentinelClient(config);

    client.securityEvent({ type: 'sensitive_action', action: 'export', outcome: 'success' });
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    expect(firstRequest(fetchMock).signal).toBeInstanceOf(AbortSignal);
    client.close();
  });

  it('strips the query string from the target before delivery', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ status: 202 });
    vi.stubGlobal('fetch', fetchMock);
    const client = new SentinelClient(config);
    const res = Object.assign(new EventEmitter(), { statusCode: 200 });
    const req = { headers: {}, method: 'GET', originalUrl: '/reset?token=abc123', baseUrl: '' };

    client.expressMiddleware()(req as never, res as never, () => undefined);
    res.emit('finish');
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    const { events } = firstRequest(fetchMock);
    expect(events[0]?.['action']).toMatchObject({ target: '/reset' });
    expect(JSON.stringify(events)).not.toContain('abc123');
    client.close();
  });

  it('never throws from the event methods when delivery fails', async () => {
    const fetchMock = vi.fn().mockRejectedValue(new Error('network down'));
    vi.stubGlobal('fetch', fetchMock);
    const client = new SentinelClient(config);

    expect(() => client.securityEvent({ type: 'sensitive_action', action: 'export', outcome: 'success' })).not.toThrow();
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await client.flush();
    client.close();
  });

  it('does not throw from the express finish handler when capture fails', () => {
    const client = new SentinelClient(config);
    const res = new EventEmitter();
    const req = {
      headers: {},
      method: 'GET',
      originalUrl: '/x',
      baseUrl: '',
      get route(): never {
        throw new Error('boom');
      },
    };

    client.expressMiddleware()(req as never, res as never, () => undefined);

    expect(() => res.emit('finish')).not.toThrow();
    client.close();
  });

  it('bounds queued events and concurrent deliveries during an outage', () => {
    const fetchMock = vi.fn().mockReturnValue(new Promise(() => undefined));
    vi.stubGlobal('fetch', fetchMock);
    const client = new SentinelClient({ ...config, batchSize: 100 });

    for (let index = 0; index < 1700; index += 1) {
      client.securityEvent({ type: 'sensitive_action', action: 'export', outcome: 'success' });
    }

    expect(fetchMock).toHaveBeenCalledTimes(5);
    expect((client as unknown as { queue: unknown[] }).queue).toHaveLength(1000);
    client.close();
  });

  it('caps the batch size at the server limit of 100', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ status: 202 });
    vi.stubGlobal('fetch', fetchMock);
    const client = new SentinelClient({ ...config, batchSize: 500 });

    for (let index = 0; index < 100; index += 1) {
      client.securityEvent({ type: 'sensitive_action', action: 'export', outcome: 'success' });
    }
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    expect(firstRequest(fetchMock).events).toHaveLength(100);
    client.close();
  });
});
