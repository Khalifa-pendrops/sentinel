import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  authenticateDashboardUser,
  getPermissionsForRole,
  hashApiKey,
  hasPermission,
  parseDashboardUsers,
  signSessionToken,
  verifySessionToken,
  type SentinelPermission,
  type SentinelRole,
} from '@sentinel/auth';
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

interface AuthContext {
  organizationId: string;
  role: SentinelRole;
  authType: 'dashboard_session' | 'api_key';
  sub: string;
  email?: string;
}

function extractBearerToken(request: FastifyRequest): string | null {
  const header = request.headers['authorization'];
  if (typeof header !== 'string') {
    return null;
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1];
  return token !== undefined && token.length > 0 ? token : null;
}

async function authenticateRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  requiredPermission: SentinelPermission,
): Promise<AuthContext | null> {
  const bearerToken = extractBearerToken(request);
  if (bearerToken !== null) {
    const secret = process.env['SENTINEL_AUTH_SECRET'] ?? '';
    const session = verifySessionToken(bearerToken, secret);
    if (session === null) {
      await reply.code(401).send({ error: 'invalid or expired session token' });
      return null;
    }

    if (!hasPermission(session.role, requiredPermission)) {
      await reply.code(403).send({
        error: 'insufficient permissions',
        role: session.role,
        requiredPermission,
      });
      return null;
    }

    return {
      organizationId: session.organizationId,
      role: session.role,
      authType: 'dashboard_session',
      sub: session.sub,
      email: session.email,
    };
  }

  const allowApiKeyFallback = process.env['ALLOW_API_KEY_READ_FALLBACK'] !== 'false';
  if (!allowApiKeyFallback) {
    await reply.code(401).send({ error: 'dashboard session token required' });
    return null;
  }

  const apiKey = request.headers['x-sentinel-api-key'];
  if (typeof apiKey !== 'string') {
    await reply.code(401).send({ error: 'missing authentication credentials' });
    return null;
  }

  const salt = process.env['SENTINEL_INGESTION_API_KEY_SALT'] ?? '';
  const hashedKey = hashApiKey(apiKey, salt);
  const keyRecord = await findApiKeyByHash(hashedKey);

  if (keyRecord === null) {
    await reply.code(401).send({ error: 'invalid api key' });
    return null;
  }

  return {
    organizationId: keyRecord.organizationId,
    role: 'responder',
    authType: 'api_key',
    sub: keyRecord.hashedKey,
  };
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

  app.post('/v1/auth/login', async (request, reply) => {
    const secret = process.env['SENTINEL_AUTH_SECRET'] ?? '';
    const users = parseDashboardUsers(process.env['SENTINEL_DASHBOARD_USERS']);
    if (secret.trim().length === 0 || users.length === 0) {
      return reply.code(503).send({
        error: 'dashboard authentication is not configured (set SENTINEL_AUTH_SECRET and SENTINEL_DASHBOARD_USERS)',
      });
    }

    const body = request.body as Record<string, unknown> | null | undefined;
    const email = typeof body === 'object' && body !== null ? body['email'] : undefined;
    const password = typeof body === 'object' && body !== null ? body['password'] : undefined;

    if (typeof email !== 'string' || typeof password !== 'string' || email.trim().length === 0 || password.length === 0) {
      return reply.code(400).send({ error: 'email and password are required' });
    }

    const user = authenticateDashboardUser(users, email, password);
    if (user === null) {
      return reply.code(401).send({ error: 'invalid email or password' });
    }

    const { token, payload } = signSessionToken(
      {
        sub: user.sub,
        email: user.email,
        role: user.role,
        organizationId: user.organizationId,
      },
      secret,
    );

    return reply.code(200).send({
      token,
      expiresAt: new Date(payload.exp * 1000).toISOString(),
      user: {
        sub: user.sub,
        email: user.email,
        role: user.role,
        organizationId: user.organizationId,
      },
      permissions: getPermissionsForRole(user.role),
    });
  });

  app.get('/v1/auth/me', async (request, reply) => {
    const bearerToken = extractBearerToken(request);
    if (bearerToken === null) {
      return reply.code(401).send({ error: 'missing session token' });
    }
    const secret = process.env['SENTINEL_AUTH_SECRET'] ?? '';
    const session = verifySessionToken(bearerToken, secret);
    if (session === null) {
      return reply.code(401).send({ error: 'invalid or expired session token' });
    }

    return reply.code(200).send({
      user: {
        sub: session.sub,
        email: session.email,
        role: session.role,
        organizationId: session.organizationId,
      },
      permissions: getPermissionsForRole(session.role),
    });
  });

  app.get('/v1/events', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, 'events:read');
    if (auth === null) {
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
      organizationId: auth.organizationId,
      ...(actionType !== undefined ? { actionType } : {}),
      ...(since !== undefined ? { since } : {}),
      ...(until !== undefined ? { until } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(cursor !== undefined ? { cursor } : {}),
    });

    return reply.code(200).send(result);
  });

  app.get('/v1/incidents', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, 'incidents:read');
    if (auth === null) {
      return reply;
    }

    const query = request.query as Record<string, unknown>;
    const cursor = typeof query['cursor'] === 'string' ? query['cursor'] : undefined;
    const limitRaw = typeof query['limit'] === 'string' ? Number(query['limit']) : undefined;
    const limit = limitRaw !== undefined && !Number.isNaN(limitRaw) ? limitRaw : undefined;

    const result = await listIncidents({
      organizationId: auth.organizationId,
      ...(limit !== undefined ? { limit } : {}),
      ...(cursor !== undefined ? { cursor } : {}),
    });

    return reply.code(200).send({
      incidents: result.incidents.map((incident) => buildIncidentSummary(incident)),
      nextCursor: result.nextCursor,
    });
  });

  app.get('/v1/incidents/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, 'incidents:read');
    if (auth === null) {
      return reply;
    }

    const params = request.params as Record<string, unknown>;
    const incidentId = params['id'];
    if (typeof incidentId !== 'string' || incidentId.trim().length === 0) {
      return reply.code(400).send({ error: 'invalid incident id' });
    }

    const incident = await getIncidentById(incidentId, auth.organizationId);
    if (incident === null) {
      return reply.code(404).send({ error: 'incident not found' });
    }

    return reply.code(200).send(buildIncidentDetail(incident));
  });

  app.post('/v1/incidents/:id/investigate', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, 'incidents:investigate');
    if (auth === null) {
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

    const incident = await getIncidentById(incidentId, auth.organizationId);
    if (incident === null) {
      return reply.code(404).send({ error: 'incident not found' });
    }

    const result = await investigateIncidentRecord(incident, question.trim());
    return reply.code(200).send(result);
  });

  app.get('/v1/incidents/:id/remediation', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, 'remediation:read');
    if (auth === null) {
      return reply;
    }

    const params = request.params as Record<string, unknown>;
    const incidentId = params['id'];
    if (typeof incidentId !== 'string' || incidentId.trim().length === 0) {
      return reply.code(400).send({ error: 'invalid incident id' });
    }

    const incident = await getIncidentById(incidentId, auth.organizationId);
    if (incident === null) {
      return reply.code(404).send({ error: 'incident not found' });
    }

    const cutoff = getIncidentRemediationCutoff(incident);
    const postIncidentEvents = await listEventsSince(auth.organizationId, cutoff, 200);
    return reply.code(200).send(buildRemediationReport(incident, postIncidentEvents));
  });

  app.get('/v1/telemetry/gaps', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, 'telemetry:read');
    if (auth === null) {
      return reply;
    }

    const query = request.query as Record<string, unknown>;
    const staleMinutesRaw = typeof query['staleMinutes'] === 'string' ? Number(query['staleMinutes']) : undefined;
    const staleThresholdMs =
      staleMinutesRaw !== undefined && Number.isFinite(staleMinutesRaw) && staleMinutesRaw > 0
        ? staleMinutesRaw * 60 * 1000
        : undefined;

    const freshness = await getTelemetryFreshness(auth.organizationId);
    return reply
      .code(200)
      .send(evaluateTelemetryGaps(freshness, staleThresholdMs !== undefined ? { staleThresholdMs } : undefined));
  });
}
