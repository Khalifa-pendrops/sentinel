import type { FastifyInstance } from 'fastify';
import { logger } from '@sentinel/shared';
import { parseSentinelEvent, type SentinelEvent } from '@sentinel/event-schema';
import { hashApiKey } from '@sentinel/auth';
import { findApiKeyByHash, findUnpublishedEvent, markEventPublished, saveEvent } from '@sentinel/db';
import { redactEvent } from '@sentinel/redaction';
import { publishEvent } from './publisher.js';
import { SlidingWindowRateLimiter } from './rate-limit.js';

const MAX_BATCH_SIZE = 100;
const DEFAULT_RATE_LIMIT_PER_MIN = 120;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;

function resolveRateLimitPerMin(): number {
  const raw = process.env['INGESTION_RATE_LIMIT_PER_MIN'];
  if (raw === undefined || raw.trim().length === 0) {
    return DEFAULT_RATE_LIMIT_PER_MIN;
  }
  const parsed = Number(raw);
  if (Number.isNaN(parsed) || !Number.isFinite(parsed) || parsed < 0) {
    return DEFAULT_RATE_LIMIT_PER_MIN;
  }
  return Math.floor(parsed);
}

type EventStatus = 'accepted' | 'duplicate' | 'invalid' | 'organization_mismatch';

interface EventResult {
  id: string;
  status: EventStatus;
  reason?: string;
}

function extractPossibleId(raw: unknown): string {
  if (typeof raw === 'object' && raw !== null && typeof (raw as Record<string, unknown>)['id'] === 'string') {
    return (raw as Record<string, unknown>)['id'] as string;
  }
  return 'unknown';
}

async function processEvent(rawEvent: unknown, organizationId: string): Promise<EventResult> {
  const parsed = parseSentinelEvent(rawEvent);
  if (!parsed.ok) {
    return { id: extractPossibleId(rawEvent), status: 'invalid', reason: parsed.reason };
  }

  const { organizationId: claimedOrganizationId, ...clientEvent } = parsed.event;
  if (claimedOrganizationId !== undefined && claimedOrganizationId !== organizationId) {
    logger.warn('organization mismatch on event submission', {
      claimedOrganizationId,
      authenticatedOrganizationId: organizationId,
    });
    return { id: clientEvent.id, status: 'organization_mismatch' };
  }

  const event: SentinelEvent = {
    ...clientEvent,
    organizationId,
    ingestionTimestamp: new Date().toISOString(),
  };
  const redactedEvent = redactEvent(event);
  const { created } = await saveEvent(redactedEvent);

  if (!created) {
    const pendingEvent = await findUnpublishedEvent(redactedEvent.id, organizationId);
    if (pendingEvent === null) {
      logger.info('duplicate event ignored', { eventId: redactedEvent.id });
      return { id: redactedEvent.id, status: 'duplicate' };
    }

    await publishEvent(pendingEvent);
    await markEventPublished(pendingEvent.id, organizationId);
    logger.info('unpublished event re-published', { eventId: pendingEvent.id, organizationId });
    return { id: pendingEvent.id, status: 'accepted' };
  }

  await publishEvent(redactedEvent);
  await markEventPublished(redactedEvent.id, organizationId);
  logger.info('event accepted', { eventId: redactedEvent.id, organizationId });
  return { id: redactedEvent.id, status: 'accepted' };
}

export function registerRoutes(app: FastifyInstance): void {
  const rateLimiter = new SlidingWindowRateLimiter({
    maxRequests: resolveRateLimitPerMin(),
    windowMs: RATE_LIMIT_WINDOW_MS,
  });

  app.get('/health', async (_request, reply) => {
    return reply.code(200).send({ status: 'ok' });
  });

  app.post('/v1/events', async (request, reply) => {
    const apiKey = request.headers['x-sentinel-api-key'];
    if (typeof apiKey !== 'string') {
      return reply.code(401).send({ error: 'missing api key' });
    }

    const salt = process.env['SENTINEL_INGESTION_API_KEY_SALT'] ?? '';
    const hashedKey = hashApiKey(apiKey, salt);
    const keyRecord = await findApiKeyByHash(hashedKey);

    if (keyRecord === null) {
      return reply.code(401).send({ error: 'invalid api key' });
    }

    const rateDecision = rateLimiter.check(hashedKey);
    reply.header('X-RateLimit-Limit', String(rateDecision.limit));
    reply.header('X-RateLimit-Remaining', String(rateDecision.remaining));
    if (!rateDecision.allowed) {
      reply.header('Retry-After', String(rateDecision.retryAfterSeconds));
      logger.warn('ingestion rate limit exceeded', {
        organizationId: keyRecord.organizationId,
        retryAfterSeconds: rateDecision.retryAfterSeconds,
      });
      return reply.code(429).send({
        error: 'rate limit exceeded',
        retryAfterSeconds: rateDecision.retryAfterSeconds,
      });
    }

    if (Array.isArray(request.body)) {
      if (request.body.length > MAX_BATCH_SIZE) {
        return reply.code(413).send({ error: 'batch too large', maxBatchSize: MAX_BATCH_SIZE });
      }

      const results: EventResult[] = await Promise.all(
        request.body.map((rawEvent) => processEvent(rawEvent, keyRecord.organizationId)),
      );
      return reply.code(202).send({ results });
    }

    const result = await processEvent(request.body, keyRecord.organizationId);

    if (result.status === 'invalid') {
      return reply.code(400).send({ error: 'invalid event payload', reason: result.reason });
    }
    if (result.status === 'organization_mismatch') {
      return reply.code(403).send({ error: 'organization mismatch' });
    }
    if (result.status === 'duplicate') {
      return reply.code(202).send({ accepted: true, duplicate: true });
    }
    return reply.code(202).send({ accepted: true });
  });
}
