import type { CorrelatedIncident } from '@sentinel/correlation-engine';
import { prisma } from './client.js';

const MAX_RETRIES = 3;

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

