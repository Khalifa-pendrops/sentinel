import { Prisma, type Event as PrismaEvent } from '@prisma/client';
import type { SentinelEvent } from '@sentinel/event-schema';
import { prisma } from './client.js';

export async function saveEvent(event: SentinelEvent): Promise<{ created: boolean }> {
  try {
    await prisma.event.create({
      data: {
        id: event.id,
        organizationId: event.organizationId,
        sourceType: event.source.type,
        actorId: event.actor?.id ?? null,
        resourceId: event.resource?.id ?? null,
        actionType: event.action.type,
        actionCategory: event.action.category,
        actionTarget: event.action.target ?? null,
        integrationId: event.source.integrationId,
        requestId: event.request?.requestId ?? null,
        sourceIp: event.request?.sourceIp ?? null,
        userAgent: event.request?.userAgent ?? null,
        outcomeStatus: event.outcome.status,
        confidence: event.confidence,
        payload: event.payload as Prisma.InputJsonValue,
        envelope: event as unknown as Prisma.InputJsonValue,
        timestamp: new Date(event.timestamp),
      },
    });
    return { created: true };
  } catch (error: unknown) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
      return { created: false };
    }
    throw error;
  }
}

export interface ListEventsParams {
  organizationId: string;
  actionType?: string;
  since?: Date;
  until?: Date;
  limit?: number;
  cursor?: string;
}

export interface ListEventsResult {
  events: PrismaEvent[];
  nextCursor: string | null;
}

export async function listEvents(params: ListEventsParams): Promise<ListEventsResult> {
  const limit = params.limit !== undefined && params.limit > 0 && params.limit <= 100 ? params.limit : 25;

  const timestampFilter: Prisma.DateTimeFilter<'Event'> = {};
  if (params.since !== undefined) {
    timestampFilter.gte = params.since;
  }
  if (params.until !== undefined) {
    timestampFilter.lte = params.until;
  }

  const where: Prisma.EventWhereInput = {
    organizationId: params.organizationId,
  };
  if (params.actionType !== undefined) {
    where.actionType = params.actionType;
  }
  if (params.since !== undefined || params.until !== undefined) {
    where.timestamp = timestampFilter;
  }

  const events = await prisma.event.findMany({
    where,
    orderBy: { timestamp: 'desc' },
    take: limit + 1,
    ...(params.cursor !== undefined ? { cursor: { id: params.cursor }, skip: 1 } : {}),
  });

  const hasMore = events.length > limit;
  const page = hasMore ? events.slice(0, limit) : events;
  const lastEvent = page[page.length - 1];
  const nextCursor = hasMore && lastEvent !== undefined ? lastEvent.id : null;

  return { events: page, nextCursor };
}

export async function listEventsSince(
  organizationId: string,
  since: Date,
  limit = 200,
): Promise<SentinelEvent[]> {
  const cappedLimit = limit > 0 && limit <= 500 ? limit : 200;
  const rows = await prisma.event.findMany({
    where: {
      organizationId,
      timestamp: { gt: since },
    },
    select: {
      envelope: true,
    },
    orderBy: { timestamp: 'desc' },
    take: cappedLimit,
  });

  const events: SentinelEvent[] = [];
  for (const row of rows) {
    if (row.envelope !== null && row.envelope !== undefined) {
      events.push(row.envelope as unknown as SentinelEvent);
    }
  }
  return events;
}

export interface TelemetrySourceFreshness {
  sourceType: string;
  integrationId: string;
  lastIngestedAt: Date | null;
  eventCount: number;
}

export async function getTelemetryFreshness(organizationId: string): Promise<TelemetrySourceFreshness[]> {
  const groups = await prisma.event.groupBy({
    by: ['sourceType', 'integrationId'],
    where: { organizationId },
    _max: { ingestedAt: true },
    _count: { _all: true },
  });

  return groups.map((group) => ({
    sourceType: group.sourceType,
    integrationId: group.integrationId,
    lastIngestedAt: group._max.ingestedAt,
    eventCount: group._count._all,
  }));
}
