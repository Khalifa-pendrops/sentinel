import { describe, expect, it } from 'vitest';
import { parseSentinelEvent } from '../../packages/event-schema/src/validate.js';

const validEvent: Record<string, unknown> = {
  id: 'evt_1',
  timestamp: '2026-10-27T10:00:00.000Z',
  source: { type: 'application', integrationId: 'demo-app' },
  action: { type: 'http.request', category: 'http', target: '/health' },
  outcome: { status: 'success' },
  confidence: 1,
  payload: {},
};

function variant(overrides: Record<string, unknown>): Record<string, unknown> {
  return { ...validEvent, ...overrides };
}

function nested(depth: number): Record<string, unknown> {
  let value: Record<string, unknown> = {};
  for (let level = 1; level < depth; level += 1) {
    value = { a: value };
  }
  return value;
}

describe('parseSentinelEvent', () => {
  it('accepts a minimal event and leaves organizationId unset', () => {
    const result = parseSentinelEvent(validEvent);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.event.id).toBe('evt_1');
      expect(result.event.organizationId).toBeUndefined();
    }
  });

  it('keeps a client-supplied organizationId so the caller can compare it', () => {
    const result = parseSentinelEvent(variant({ organizationId: 'org_a' }));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.event.organizationId).toBe('org_a');
    }
  });

  it.each([null, 'text', 42, []])('rejects %j as the whole event', (input) => {
    expect(parseSentinelEvent(input).ok).toBe(false);
  });

  it('rejects a missing id', () => {
    expect(parseSentinelEvent(variant({ id: undefined })).ok).toBe(false);
  });

  it('rejects an id longer than 128 characters', () => {
    expect(parseSentinelEvent(variant({ id: 'x'.repeat(129) })).ok).toBe(false);
    expect(parseSentinelEvent(variant({ id: 'x'.repeat(128) })).ok).toBe(true);
  });

  it('rejects an unparseable timestamp', () => {
    expect(parseSentinelEvent(variant({ timestamp: 'yesterday-ish' })).ok).toBe(false);
  });

  it('rejects an unknown source type', () => {
    expect(parseSentinelEvent(variant({ source: { type: 'mainframe', integrationId: 'x' } })).ok).toBe(false);
  });

  it('rejects an unknown outcome status', () => {
    expect(parseSentinelEvent(variant({ outcome: { status: 'maybe' } })).ok).toBe(false);
  });

  it.each([-0.1, 1.1, Number.NaN])('rejects confidence %s', (confidence) => {
    expect(parseSentinelEvent(variant({ confidence })).ok).toBe(false);
  });

  it.each([undefined, null, []])('rejects payload %j', (payload) => {
    expect(parseSentinelEvent(variant({ payload })).ok).toBe(false);
  });

  it('rejects a missing action category', () => {
    expect(parseSentinelEvent(variant({ action: { type: 'http.request' } })).ok).toBe(false);
  });

  it('rejects an actor without a type', () => {
    expect(parseSentinelEvent(variant({ actor: { id: 'user_1' } })).ok).toBe(false);
  });

  it('rejects non-string request fields', () => {
    expect(parseSentinelEvent(variant({ request: { requestId: 123 } })).ok).toBe(false);
  });

  it('rejects malformed security signals', () => {
    expect(parseSentinelEvent(variant({ securitySignals: [{ type: 'x' }] })).ok).toBe(false);
    expect(parseSentinelEvent(variant({ securitySignals: 'nope' })).ok).toBe(false);
  });

  it('drops unknown top-level fields', () => {
    const result = parseSentinelEvent(variant({ admin: true, ingestionTimestamp: '2020-01-01T00:00:00.000Z' }));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.event).not.toHaveProperty('admin');
      expect(result.event).not.toHaveProperty('ingestionTimestamp');
    }
  });

  it('keeps valid optional sections', () => {
    const result = parseSentinelEvent(
      variant({
        actor: { type: 'user', id: 'user_1', provider: 'password' },
        resource: { type: 'invoice', id: 'inv_9', name: 'March' },
        request: { requestId: 'req_1', sourceIp: '203.0.113.7', userAgent: 'curl/8' },
        securitySignals: [{ type: 'probe', description: 'path traversal attempt' }],
      }),
    );
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.event.actor).toEqual({ type: 'user', id: 'user_1', provider: 'password' });
      expect(result.event.resource).toEqual({ type: 'invoice', id: 'inv_9', name: 'March' });
      expect(result.event.request).toEqual({ requestId: 'req_1', sourceIp: '203.0.113.7', userAgent: 'curl/8' });
      expect(result.event.securitySignals).toEqual([{ type: 'probe', description: 'path traversal attempt' }]);
    }
  });

  it('accepts a payload nested 8 levels deep', () => {
    expect(parseSentinelEvent(variant({ payload: nested(8) })).ok).toBe(true);
  });

  it('rejects a payload nested 9 levels deep', () => {
    expect(parseSentinelEvent(variant({ payload: nested(9) })).ok).toBe(false);
  });

  it('names the offending field in the reason', () => {
    const result = parseSentinelEvent(variant({ confidence: 5 }));
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toContain('event.confidence');
    }
  });
});
