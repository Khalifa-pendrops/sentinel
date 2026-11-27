import type { Detection } from '@sentinel/detection-engine';
import type { EvidenceLevel, SentinelEvent } from '@sentinel/event-schema';
import { prisma } from './client.js';

export async function saveDetections(detections: Detection[]): Promise<void> {
  for (const detection of detections) {
    await prisma.detection.create({
      data: {
        id: detection.id,
        ruleId: detection.ruleId,
        evidenceLevel: detection.evidenceLevel,
        description: detection.description,
        sourceEvents: {
          create: detection.sourceEventIds.map((eventId) => ({ eventId })),
        },
      },
    });
  }
}

export interface RecentDetectionsResult {
  detections: Detection[];
  events: SentinelEvent[];
}

export async function getRecentDetectionsAndEvents(
  organizationId: string,
  windowMs: number = 15 * 60 * 1000,
): Promise<RecentDetectionsResult> {
  const since = new Date(Date.now() - windowMs);
  const rows = await prisma.detection.findMany({
    where: {
      createdAt: { gte: since },
      sourceEvents: {
        some: {
          event: {
            organizationId,
          },
        },
      },
    },
    include: {
      sourceEvents: {
        include: {
          event: true,
        },
      },
    },
    orderBy: { createdAt: 'desc' },
    take: 100,
  });

  const detections: Detection[] = [];
  const eventsMap = new Map<string, SentinelEvent>();

  for (const row of rows) {
    const sourceEventIds: string[] = [];
    for (const link of row.sourceEvents) {
      sourceEventIds.push(link.eventId);
      if (link.event.envelope) {
        eventsMap.set(link.eventId, link.event.envelope as unknown as SentinelEvent);
      }
    }
    detections.push({
      id: row.id,
      ruleId: row.ruleId,
      evidenceLevel: row.evidenceLevel as EvidenceLevel,
      description: row.description,
      sourceEventIds,
    });
  }

  return {
    detections,
    events: Array.from(eventsMap.values()),
  };
}
