import type { CorrelatedIncident } from '@sentinel/correlation-engine';
import type { Detection } from '@sentinel/detection-engine';
import type { EvidenceLevel, SentinelEvent } from '@sentinel/event-schema';
import { prisma } from './client.js';

const MAX_RETRIES = 3;

export interface IncidentWithDetails {
  id: string;
  organizationId: string;
  createdAt: Date;
  detections: Detection[];
  events: SentinelEvent[];
}

export interface ListIncidentsParams {
  organizationId: string;
  limit?: number;
  cursor?: string;
}

export interface ListIncidentsResult {
  incidents: IncidentWithDetails[];
  nextCursor: string | null;
}

interface RawIncidentRow {
  id: string;
  organizationId: string;
  createdAt: Date;
  detections: Array<{
    id: string;
    ruleId: string;
    evidenceLevel: string;
    description: string;
    sourceEvents: Array<{
      eventId: string;
      event: {
        envelope: unknown;
      };
    }>;
  }>;
}

function mapIncidentRow(row: RawIncidentRow): IncidentWithDetails {
  const detections: Detection[] = [];
  const eventsMap = new Map<string, SentinelEvent>();

  for (const detection of row.detections) {
    const sourceEventIds: string[] = [];
    for (const link of detection.sourceEvents) {
      sourceEventIds.push(link.eventId);
      if (link.event.envelope !== null && link.event.envelope !== undefined) {
        eventsMap.set(link.eventId, link.event.envelope as SentinelEvent);
      }
    }
    detections.push({
      id: detection.id,
      ruleId: detection.ruleId,
      evidenceLevel: detection.evidenceLevel as EvidenceLevel,
      description: detection.description,
      sourceEventIds,
    });
  }

  return {
    id: row.id,
    organizationId: row.organizationId,
    createdAt: row.createdAt,
    detections,
    events: Array.from(eventsMap.values()),
  };
}

async function executeWithRetry<T>(operation: () => Promise<T>): Promise<T> {
  let attempt = 0;
  while (true) {
    try {
      return await operation();
    } catch (error: unknown) {
      attempt += 1;
      const isDeadlockOrConflict =
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        (error.code === '40P01' || error.code === 'P2002' || error.code === 'P2034');

      if (attempt >= MAX_RETRIES || !isDeadlockOrConflict) {
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 50 * Math.pow(2, attempt) + Math.random() * 50));
    }
  }
}

export async function saveIncident(incident: CorrelatedIncident, organizationId: string): Promise<void> {
  const detectionIds = [...incident.detections.map((detection) => detection.id)].sort();
  if (detectionIds.length === 0) {
    return;
  }

  await executeWithRetry(async () => {
    // Check if any of these detections are already linked to an existing incident
    const existingAssignments = await prisma.detection.findMany({
      where: { id: { in: detectionIds }, incidentId: { not: null } },
      select: { incidentId: true },
    });

    const existingIncidentId = existingAssignments.find((a) => a.incidentId !== null)?.incidentId;
    const targetIncidentId = existingIncidentId ?? incident.id;

    if (!existingIncidentId) {
      await prisma.incident.upsert({
        where: { id: targetIncidentId },
        update: {},
        create: {
          id: targetIncidentId,
          organizationId,
        },
      });
    }

    await prisma.detection.updateMany({
      where: { id: { in: detectionIds } },
      data: { incidentId: targetIncidentId },
    });
  });
}

export async function listIncidents(params: ListIncidentsParams): Promise<ListIncidentsResult> {
  const limit = params.limit !== undefined && params.limit > 0 && params.limit <= 100 ? params.limit : 25;

  const rows = await prisma.incident.findMany({
    where: {
      organizationId: params.organizationId,
      detections: {
        some: {},
      },
    },
    include: {
      detections: {
        orderBy: { createdAt: 'asc' },
        include: {
          sourceEvents: {
            include: {
              event: {
                select: {
                  envelope: true,
                },
              },
            },
          },
        },
      },
    },
    orderBy: { createdAt: 'desc' },
    take: limit + 1,
    ...(params.cursor !== undefined ? { cursor: { id: params.cursor }, skip: 1 } : {}),
  });

  const hasMore = rows.length > limit;
  const page = hasMore ? rows.slice(0, limit) : rows;
  const lastRow = page[page.length - 1];
  const nextCursor = hasMore && lastRow !== undefined ? lastRow.id : null;

  return {
    incidents: page.map((row) => mapIncidentRow(row)),
    nextCursor,
  };
}

export async function getIncidentById(incidentId: string, organizationId: string): Promise<IncidentWithDetails | null> {
  const row = await prisma.incident.findFirst({
    where: {
      id: incidentId,
      organizationId,
    },
    include: {
      detections: {
        orderBy: { createdAt: 'asc' },
        include: {
          sourceEvents: {
            include: {
              event: {
                select: {
                  envelope: true,
                },
              },
            },
          },
        },
      },
    },
  });

  if (row === null) {
    return null;
  }

  return mapIncidentRow(row);
}

