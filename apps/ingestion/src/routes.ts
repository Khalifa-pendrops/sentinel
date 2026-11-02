import type { FastifyInstance } from 'fastify';
import { logger } from '@sentinel/shared';
import { hashApiKey } from '@sentinel/auth';
import { findApiKeyByHash, findUnpublishedEvent, markEventPublished, prisma, saveEvent } from '@sentinel/db';
import { redactEvent } from '@sentinel/redaction';
import { isValidSentinelEvent } from './validation.js';
import { publishEvent } from './publisher.js';

type EventStatus = 'accepted' | 'duplicate' | 'invalid' | 'organization_mismatch';

interface EventResult {
  id: string;
  status: EventStatus;
}

function extractPossibleId(raw: unknown): string {
  if (typeof raw === 'object' && raw !== null && typeof (raw as Record<string, unknown>)['id'] === 'string') {
    return (raw as Record<string, unknown>)['id'] as string;
  }
  return 'unknown';
}

async function processEvent(rawEvent: unknown, organizationId: string): Promise<EventResult> {
  if (!isValidSentinelEvent(rawEvent)) {
    return { id: extractPossibleId(rawEvent), status: 'invalid' };
  }

  if (rawEvent.organizationId !== organizationId) {
    logger.warn('organization mismatch on event submission', {
      claimedOrganizationId: rawEvent.organizationId,
      authenticatedOrganizationId: organizationId,
    });
    return { id: rawEvent.id, status: 'organization_mismatch' };
  }

  const redactedEvent = redactEvent(rawEvent);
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
  app.get('/health', async (_request, reply) => {
    try {
      await prisma.$queryRaw`SELECT 1`;
      return reply.code(200).send({ status: 'ok', db: 'connected' });
    } catch (error) {
      return reply.code(503).send({ status: 'error', error: String(error) });
    }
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

    if (Array.isArray(request.body)) {
      const results: EventResult[] = [];
      for (const rawEvent of request.body) {
        results.push(await processEvent(rawEvent, keyRecord.organizationId));
      }
      return reply.code(202).send({ results });
    }

    const result = await processEvent(request.body, keyRecord.organizationId);

    if (result.status === 'invalid') {
      return reply.code(400).send({ error: 'invalid event payload' });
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
