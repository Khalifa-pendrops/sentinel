import type { ClientEvent, EventSourceType, OutcomeStatus, SecuritySignal } from './sentinel-event.js';

const SOURCE_TYPES: readonly string[] = ['application', 'gcp', 'identity', 'billing', 'cicd'];
const OUTCOME_STATUSES: readonly string[] = ['success', 'failure', 'blocked', 'unknown'];
const MAX_SECURITY_SIGNALS = 50;
const MAX_PAYLOAD_DEPTH = 8;

export type ParseResult = { ok: true; event: ClientEvent } | { ok: false; reason: string };

class ValidationError extends Error {}

type Fields = Record<string, unknown>;

function fail(path: string, expectation: string): never {
  throw new ValidationError(path + ' ' + expectation);
}

function asObject(value: unknown, path: string): Fields {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return fail(path, 'must be an object');
  }
  return value as Fields;
}

function requiredString(fields: Fields, key: string, path: string, max: number): string {
  const value = fields[key];
  if (typeof value !== 'string' || value.length === 0 || value.length > max) {
    return fail(path + '.' + key, 'must be a non-empty string of at most ' + max + ' characters');
  }
  return value;
}

function optionalString(fields: Fields, key: string, path: string, max: number): string | undefined {
  const value = fields[key];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string' || value.length > max) {
    return fail(path + '.' + key, 'must be a string of at most ' + max + ' characters');
  }
  return value;
}

function allowedValue(value: string, allowed: readonly string[], path: string): string {
  if (!allowed.includes(value)) {
    return fail(path, 'must be one of: ' + allowed.join(', '));
  }
  return value;
}

function assertMaxDepth(value: unknown, path: string, remaining: number): void {
  if (typeof value !== 'object' || value === null) {
    return;
  }
  if (remaining === 0) {
    fail(path, 'is nested too deeply (maximum ' + MAX_PAYLOAD_DEPTH + ' levels)');
  }
  const children: unknown[] = Array.isArray(value) ? value : Object.values(value as Fields);
  for (const child of children) {
    assertMaxDepth(child, path, remaining - 1);
  }
}

function parseActor(value: unknown): NonNullable<ClientEvent['actor']> {
  const fields = asObject(value, 'event.actor');
  const id = optionalString(fields, 'id', 'event.actor', 256);
  const provider = optionalString(fields, 'provider', 'event.actor', 64);
  return {
    type: requiredString(fields, 'type', 'event.actor', 64),
    ...(id !== undefined ? { id } : {}),
    ...(provider !== undefined ? { provider } : {}),
  };
}

function parseResource(value: unknown): NonNullable<ClientEvent['resource']> {
  const fields = asObject(value, 'event.resource');
  const id = optionalString(fields, 'id', 'event.resource', 256);
  const name = optionalString(fields, 'name', 'event.resource', 512);
  return {
    type: requiredString(fields, 'type', 'event.resource', 64),
    ...(id !== undefined ? { id } : {}),
    ...(name !== undefined ? { name } : {}),
  };
}

function parseRequest(value: unknown): NonNullable<ClientEvent['request']> {
  const fields = asObject(value, 'event.request');
  const requestId = optionalString(fields, 'requestId', 'event.request', 256);
  const traceId = optionalString(fields, 'traceId', 'event.request', 256);
  const spanId = optionalString(fields, 'spanId', 'event.request', 256);
  const sourceIp = optionalString(fields, 'sourceIp', 'event.request', 64);
  const userAgent = optionalString(fields, 'userAgent', 'event.request', 1024);
  return {
    ...(requestId !== undefined ? { requestId } : {}),
    ...(traceId !== undefined ? { traceId } : {}),
    ...(spanId !== undefined ? { spanId } : {}),
    ...(sourceIp !== undefined ? { sourceIp } : {}),
    ...(userAgent !== undefined ? { userAgent } : {}),
  };
}

function parseSecuritySignals(value: unknown): SecuritySignal[] {
  if (!Array.isArray(value) || value.length > MAX_SECURITY_SIGNALS) {
    return fail('event.securitySignals', 'must be an array of at most ' + MAX_SECURITY_SIGNALS + ' items');
  }
  return value.map((item: unknown, index: number): SecuritySignal => {
    const path = 'event.securitySignals[' + index + ']';
    const fields = asObject(item, path);
    return {
      type: requiredString(fields, 'type', path, 64),
      description: requiredString(fields, 'description', path, 512),
    };
  });
}

function buildEvent(input: unknown): ClientEvent {
  const raw = asObject(input, 'event');
  const source = asObject(raw['source'], 'event.source');
  const action = asObject(raw['action'], 'event.action');
  const outcome = asObject(raw['outcome'], 'event.outcome');

  const timestamp = requiredString(raw, 'timestamp', 'event', 40);
  if (Number.isNaN(Date.parse(timestamp))) {
    return fail('event.timestamp', 'must be a valid date-time string');
  }

  const confidence = raw['confidence'];
  if (typeof confidence !== 'number' || !Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
    return fail('event.confidence', 'must be a number between 0 and 1');
  }

  const payload = asObject(raw['payload'], 'event.payload');
  assertMaxDepth(payload, 'event.payload', MAX_PAYLOAD_DEPTH);

  const organizationId = optionalString(raw, 'organizationId', 'event', 128);
  const target = optionalString(action, 'target', 'event.action', 2048);

  return {
    id: requiredString(raw, 'id', 'event', 128),
    ...(organizationId !== undefined ? { organizationId } : {}),
    timestamp,
    source: {
      type: allowedValue(requiredString(source, 'type', 'event.source', 32), SOURCE_TYPES, 'event.source.type') as EventSourceType,
      integrationId: requiredString(source, 'integrationId', 'event.source', 128),
    },
    ...(raw['actor'] !== undefined ? { actor: parseActor(raw['actor']) } : {}),
    action: {
      type: requiredString(action, 'type', 'event.action', 128),
      category: requiredString(action, 'category', 'event.action', 64),
      ...(target !== undefined ? { target } : {}),
    },
    ...(raw['resource'] !== undefined ? { resource: parseResource(raw['resource']) } : {}),
    ...(raw['request'] !== undefined ? { request: parseRequest(raw['request']) } : {}),
    outcome: {
      status: allowedValue(requiredString(outcome, 'status', 'event.outcome', 16), OUTCOME_STATUSES, 'event.outcome.status') as OutcomeStatus,
    },
    ...(raw['securitySignals'] !== undefined ? { securitySignals: parseSecuritySignals(raw['securitySignals']) } : {}),
    confidence,
    payload,
  };
}

export function parseSentinelEvent(input: unknown): ParseResult {
  try {
    return { ok: true, event: buildEvent(input) };
  } catch (error: unknown) {
    if (error instanceof ValidationError) {
      return { ok: false, reason: error.message };
    }
    throw error;
  }
}
