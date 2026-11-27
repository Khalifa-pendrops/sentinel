import type { Request, Response, NextFunction } from 'express';
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { generateId, logger } from '@sentinel/shared';
import type { ClientEvent, OutcomeStatus } from '@sentinel/event-schema';
import { redactEvent } from '@sentinel/redaction';
import type {
  SentinelConfig,
  SecurityEventInput,
  AuthorizationEventInput,
  AuthenticationEventInput,
  HttpEventInput,
} from './types.js';
import { deliverBatch } from './delivery.js';
import { endpointTarget, expressRoutePattern } from './endpoint.js';

const DEFAULT_INGESTION_URL = 'http://localhost:8080';
const DEFAULT_BATCH_SIZE = 20;
const MAX_BATCH_SIZE = 100;
const DEFAULT_FLUSH_INTERVAL_MS = 5000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_REQUEST_TIMEOUT_MS = 10000;
const MAX_QUEUE_SIZE = 1000;
const MAX_IN_FLIGHT = 5;

interface FastifyRequestState {
  start: number;
  requestId: string;
}

export class SentinelClient {
  private readonly config: SentinelConfig;
  private readonly queue: ClientEvent[] = [];
  private readonly batchSize: number;
  private readonly timer: NodeJS.Timeout;
  private readonly fastifyRequestState = new WeakMap<FastifyRequest, FastifyRequestState>();
  private inFlight = 0;
  private dropped = 0;

  constructor(config: SentinelConfig) {
    this.config = config;
    this.batchSize = Math.min(config.batchSize ?? DEFAULT_BATCH_SIZE, MAX_BATCH_SIZE);

    this.timer = setInterval(() => {
      void this.flush();
    }, config.flushIntervalMs ?? DEFAULT_FLUSH_INTERVAL_MS);
    this.timer.unref();
  }

  expressMiddleware(): (req: Request, res: Response, next: NextFunction) => void {
    return (req, res, next): void => {
      const start = Date.now();
      const requestId = generateId('req');

      res.on('finish', () => {
        try {
          const durationMs = Date.now() - start;
          const userAgent = req.headers['user-agent'];
          const expressRoute = expressRoutePattern(req.baseUrl, req.route?.path);
          this.captureHttpEvent({
            method: req.method,
            path: req.originalUrl,
            ...(expressRoute !== undefined ? { route: expressRoute } : {}),
            statusCode: res.statusCode,
            durationMs,
            requestId,
            ...(req.ip !== undefined ? { sourceIp: req.ip } : {}),
            ...(userAgent !== undefined ? { userAgent } : {}),
          });
        } catch (error: unknown) {
          logger.warn('failed to capture http event', { error: String(error) });
        }
      });

      next();
    };
  }

  fastifyPlugin(): (app: FastifyInstance) => void {
    return (app: FastifyInstance): void => {
      app.addHook('onRequest', (request, _reply, done) => {
        this.fastifyRequestState.set(request, { start: Date.now(), requestId: generateId('req') });
        done();
      });

      app.addHook('onResponse', (request: FastifyRequest, reply: FastifyReply, done) => {
        try {
          const state = this.fastifyRequestState.get(request);
          const durationMs = state !== undefined ? Date.now() - state.start : 0;
          const requestId = state !== undefined ? state.requestId : generateId('req');
          const userAgentRaw = request.headers['user-agent'];
          const userAgent = Array.isArray(userAgentRaw) ? userAgentRaw[0] : userAgentRaw;

          this.captureHttpEvent({
            method: request.method,
            path: request.url,
            ...(request.routeOptions.url !== undefined ? { route: request.routeOptions.url } : {}),
            statusCode: reply.statusCode,
            durationMs,
            requestId,
            ...(request.ip !== undefined ? { sourceIp: request.ip } : {}),
            ...(userAgent !== undefined ? { userAgent } : {}),
          });

          this.fastifyRequestState.delete(request);
        } catch (error: unknown) {
          logger.warn('failed to capture http event', { error: String(error) });
        }
        done();
      });
    };
  }

  securityEvent(input: SecurityEventInput): void {
    this.enqueue({
      id: generateId('evt'),
      timestamp: new Date().toISOString(),
      source: { type: 'application', integrationId: this.config.applicationId },
      action: { type: input.action, category: input.type },
      outcome: { status: input.outcome },
      confidence: 1,
      payload: {},
      ...(input.actorId !== undefined ? { actor: { type: 'user', id: input.actorId } } : {}),
    });
  }

  authorization(input: AuthorizationEventInput): void {
    this.enqueue({
      id: generateId('evt'),
      timestamp: new Date().toISOString(),
      source: { type: 'application', integrationId: this.config.applicationId },
      actor: { type: 'user', id: input.actorId },
      action: { type: input.action, category: 'authorization', target: input.resource },
      outcome: { status: input.decision === 'allowed' ? 'success' : 'blocked' },
      confidence: 1,
      payload: {},
    });
  }

  authenticationEvent(input: AuthenticationEventInput): void {
    this.enqueue({
      id: generateId('evt'),
      timestamp: new Date().toISOString(),
      source: { type: 'application', integrationId: this.config.applicationId },
      action: { type: input.action, category: 'authentication' },
      outcome: { status: input.outcome },
      confidence: 1,
      payload: input.method !== undefined ? { method: input.method } : {},
      ...(input.actorId !== undefined ? { actor: { type: 'user', id: input.actorId } } : {}),
    });
  }

  async flush(): Promise<void> {
    if (this.queue.length === 0 || this.inFlight >= MAX_IN_FLIGHT) {
      return;
    }

    const batch = this.queue.splice(0, this.batchSize);
    this.inFlight += 1;
    try {
      await deliverBatch(batch, {
        apiKey: this.config.apiKey,
        ingestionUrl: this.config.ingestionUrl ?? DEFAULT_INGESTION_URL,
        maxRetries: this.config.maxRetries ?? DEFAULT_MAX_RETRIES,
        timeoutMs: this.config.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
      });
    } catch (error: unknown) {
      logger.warn('batch delivery failed unexpectedly', { error: String(error) });
    } finally {
      this.inFlight -= 1;
    }
  }

  close(): void {
    clearInterval(this.timer);
  }

  private captureHttpEvent(input: HttpEventInput): void {
    const outcomeStatus: OutcomeStatus =
      input.statusCode >= 500 ? 'failure' : input.statusCode >= 400 ? 'blocked' : 'success';

    this.enqueue({
      id: generateId('evt'),
      timestamp: new Date().toISOString(),
      source: { type: 'application', integrationId: this.config.applicationId },
      action: { type: 'http.request', category: 'http', target: endpointTarget(input.route, input.path) },
      request: {
        requestId: input.requestId,
        ...(input.sourceIp !== undefined ? { sourceIp: input.sourceIp } : {}),
        ...(input.userAgent !== undefined ? { userAgent: input.userAgent } : {}),
      },
      outcome: { status: outcomeStatus },
      confidence: 1,
      payload: {
        method: input.method,
        statusCode: input.statusCode,
        durationMs: input.durationMs,
      },
    });
  }

  private enqueue(event: ClientEvent): void {
    try {
      const redacted = redactEvent(event);

      if (this.queue.length >= MAX_QUEUE_SIZE) {
        this.queue.shift();
        this.dropped += 1;
        if (this.dropped === 1 || this.dropped % 100 === 0) {
          logger.warn('event queue full, dropping oldest events', { dropped: this.dropped });
        }
      }

      this.queue.push(redacted);
      logger.debug('event queued', { eventId: redacted.id, action: redacted.action.type });

      if (this.queue.length >= this.batchSize) {
        void this.flush();
      }
    } catch (error: unknown) {
      logger.warn('failed to queue event', { error: String(error) });
    }
  }
}
