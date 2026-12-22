import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { hashApiKey } from '@sentinel/auth';
import {
  findApiKeyByHash,
  getIncidentById,
  getTelemetryFreshness,
  listEvents,
  listEventsSince,
  listIncidents,
  prisma,
} from '@sentinel/db';
import {
  buildIncidentDetail,
  buildIncidentSummary,
  buildRemediationReport,
  getIncidentRemediationCutoff,
  investigateIncidentRecord,
} from './incident-view.js';
import { evaluateTelemetryGaps } from './telemetry.js';

async function authenticateRequest(request: FastifyRequest, reply: FastifyReply): Promise<string | null> {
  const apiKey = request.headers['x-sentinel-api-key'];
  if (typeof apiKey !== 'string') {
    await reply.code(401).send({ error: 'missing api key' });
    return null;
  }

  const salt = process.env['SENTINEL_INGESTION_API_KEY_SALT'] ?? '';
  const hashedKey = hashApiKey(apiKey, salt);
  const keyRecord = await findApiKeyByHash(hashedKey);

  if (keyRecord === null) {
    await reply.code(401).send({ error: 'invalid api key' });
    return null;
  }

  return keyRecord.organizationId;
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

  app.get('/v1/events', async (request, reply) => {
    const organizationId = await authenticateRequest(request, reply);
    if (organizationId === null) {
      return reply;
    }

    const query = request.query as Record<string, unknown>;
    const actionType = typeof query['actionType'] === 'string' ? query['actionType'] : undefined;
    const sinceRaw = typeof query['since'] === 'string' ? query['since'] : undefined;
    const untilRaw = typeof query['until'] === 'string' ? query['until'] : undefined;
    const cursor = typeof query['cursor'] === 'string' ? query['cursor'] : undefined;
    const limitRaw = typeof query['limit'] === 'string' ? Number(query['limit']) : undefined;

    const since = sinceRaw !== undefined ? new Date(sinceRaw) : undefined;
    const until = untilRaw !== undefined ? new Date(untilRaw) : undefined;
    const limit = limitRaw !== undefined && !Number.isNaN(limitRaw) ? limitRaw : undefined;

    const result = await listEvents({
      organizationId,
      ...(actionType !== undefined ? { actionType } : {}),
      ...(since !== undefined ? { since } : {}),
      ...(until !== undefined ? { until } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(cursor !== undefined ? { cursor } : {}),
    });

    return reply.code(200).send(result);
  });

  app.get('/v1/incidents', async (request, reply) => {
    const organizationId = await authenticateRequest(request, reply);
    if (organizationId === null) {
      return reply;
    }

    const query = request.query as Record<string, unknown>;
    const cursor = typeof query['cursor'] === 'string' ? query['cursor'] : undefined;
    const limitRaw = typeof query['limit'] === 'string' ? Number(query['limit']) : undefined;
    const limit = limitRaw !== undefined && !Number.isNaN(limitRaw) ? limitRaw : undefined;

    const result = await listIncidents({
      organizationId,
      ...(limit !== undefined ? { limit } : {}),
      ...(cursor !== undefined ? { cursor } : {}),
    });

    return reply.code(200).send({
      incidents: result.incidents.map((incident) => buildIncidentSummary(incident)),
      nextCursor: result.nextCursor,
    });
  });

  app.get('/v1/incidents/:id', async (request, reply) => {
    const organizationId = await authenticateRequest(request, reply);
    if (organizationId === null) {
      return reply;
    }

    const params = request.params as Record<string, unknown>;
    const incidentId = params['id'];
    if (typeof incidentId !== 'string' || incidentId.trim().length === 0) {
      return reply.code(400).send({ error: 'invalid incident id' });
    }

    const incident = await getIncidentById(incidentId, organizationId);
    if (incident === null) {
      return reply.code(404).send({ error: 'incident not found' });
    }

    return reply.code(200).send(buildIncidentDetail(incident));
  });

  app.post('/v1/incidents/:id/investigate', async (request, reply) => {
    const organizationId = await authenticateRequest(request, reply);
    if (organizationId === null) {
      return reply;
    }

    const params = request.params as Record<string, unknown>;
    const incidentId = params['id'];
    if (typeof incidentId !== 'string' || incidentId.trim().length === 0) {
      return reply.code(400).send({ error: 'invalid incident id' });
    }

    const body = request.body as Record<string, unknown> | null | undefined;
    const question = typeof body === 'object' && body !== null ? body['question'] : undefined;
    if (typeof question !== 'string' || question.trim().length === 0) {
      return reply.code(400).send({ error: 'question must be a non-empty string' });
    }
    if (question.trim().length > 500) {
      return reply.code(400).send({ error: 'question must be 500 characters or fewer' });
    }

    const incident = await getIncidentById(incidentId, organizationId);
    if (incident === null) {
      return reply.code(404).send({ error: 'incident not found' });
    }

    const result = await investigateIncidentRecord(incident, question.trim());
    return reply.code(200).send(result);
  });

  app.get('/v1/incidents/:id/remediation', async (request, reply) => {
    const organizationId = await authenticateRequest(request, reply);
    if (organizationId === null) {
      return reply;
    }

    const params = request.params as Record<string, unknown>;
    const incidentId = params['id'];
    if (typeof incidentId !== 'string' || incidentId.trim().length === 0) {
      return reply.code(400).send({ error: 'invalid incident id' });
    }

    const incident = await getIncidentById(incidentId, organizationId);
    if (incident === null) {
      return reply.code(404).send({ error: 'incident not found' });
    }

    const cutoff = getIncidentRemediationCutoff(incident);
    const postIncidentEvents = await listEventsSince(organizationId, cutoff, 200);
    return reply.code(200).send(buildRemediationReport(incident, postIncidentEvents));
  });

  app.get('/v1/telemetry/gaps', async (request, reply) => {
    const organizationId = await authenticateRequest(request, reply);
    if (organizationId === null) {
      return reply;
    }

    const query = request.query as Record<string, unknown>;
    const staleMinutesRaw = typeof query['staleMinutes'] === 'string' ? Number(query['staleMinutes']) : undefined;
    const staleThresholdMs =
      staleMinutesRaw !== undefined && Number.isFinite(staleMinutesRaw) && staleMinutesRaw > 0
        ? staleMinutesRaw * 60 * 1000
        : undefined;

    const freshness = await getTelemetryFreshness(organizationId);
    return reply
      .code(200)
      .send(evaluateTelemetryGaps(freshness, staleThresholdMs !== undefined ? { staleThresholdMs } : undefined));
  });
}
