import type { SentinelEvent } from '@sentinel/event-schema';
import {
  runBaselineDetection,
  runDetection,
  runHistoricalDetection,
  type BaselineHistory,
  type EventHistory,
} from '@sentinel/detection-engine';
import { correlateDetections, type CorrelatedIncident } from '@sentinel/correlation-engine';
import {
  analyzeImpact,
  buildAttackGraph,
  generateAttackStory,
  type AttackGraph,
  type AttackStory,
  type ImpactAssessment,
} from '@sentinel/attack-graph';
import { redactEvent } from '@sentinel/redaction';
import { saveDetections, saveIncident } from '@sentinel/db';
import { logger } from '@sentinel/shared';
import {
  databaseBaselineHistory,
  databaseHistory,
  databaseRecentDetectionsProvider,
  type RecentDetectionsProvider,
} from './history.js';

export interface PipelineOptions {
  recentProvider?: RecentDetectionsProvider;
  eventHistory?: EventHistory;
  baselineHistory?: BaselineHistory;
  saveResults?: boolean;
}

export interface PipelineResult {
  incidents: CorrelatedIncident[];
  graphs: AttackGraph[];
  stories: AttackStory[];
  impacts: ImpactAssessment[];
}

function assertSingleOrganization(events: SentinelEvent[]): string {
  const firstEvent = events[0];
  if (firstEvent === undefined) {
    throw new Error('cannot run pipeline on an empty event batch');
  }

  const organizationId = firstEvent.organizationId;
  const mismatched = events.find((event) => event.organizationId !== organizationId);
  if (mismatched !== undefined) {
    throw new Error(
      'refusing to process mixed-organization batch: expected ' +
        organizationId +
        ' but found ' +
        mismatched.organizationId,
    );
  }

  return organizationId;
}

export async function runPipeline(
  rawEvents: SentinelEvent[],
  options?: PipelineOptions,
): Promise<PipelineResult> {
  const organizationId = assertSingleOrganization(rawEvents);
  const events = rawEvents.map((event) => redactEvent(event));

  const historyProvider = options?.eventHistory ?? databaseHistory;
  const baselineProvider = options?.baselineHistory ?? databaseBaselineHistory;

  const singleEventDetections = runDetection(events);
  const historicalDetections = await runHistoricalDetection(events, historyProvider);
  const baselineDetections = await runBaselineDetection(events, baselineProvider);
  const detections = [...singleEventDetections, ...historicalDetections, ...baselineDetections];
  logger.info('detection stage complete', {
    detectionCount: detections.length,
    historicalCount: historicalDetections.length,
    baselineCount: baselineDetections.length,
  });

  if (detections.length > 0 && options?.saveResults !== false) {
    await saveDetections(detections);
  }

  // Stateful correlation: Combine current detections with recent historical detections from the sliding window
  let allDetections = detections;
  let allEvents = events;

  if (detections.length > 0) {
    const recentProvider = options?.recentProvider ?? databaseRecentDetectionsProvider;
    try {
      const recent = await recentProvider.getRecent(organizationId, 15 * 60 * 1000);
      const currentDetectionIds = new Set(detections.map((d) => d.id));
      const currentEventIds = new Set(events.map((e) => e.id));

      const priorDetections = recent.detections.filter((d) => !currentDetectionIds.has(d.id));
      const priorEvents = recent.events.filter((e) => !currentEventIds.has(e.id));

      allDetections = [...priorDetections, ...detections];
      allEvents = [...priorEvents, ...events];
    } catch (error) {
      logger.warn('failed to retrieve recent detections for correlation', {
        organizationId,
        error: String(error),
      });
    }
  }

  const incidents = correlateDetections(allDetections, allEvents);
  logger.info('correlation stage complete', { incidentCount: incidents.length });

  if (options?.saveResults !== false) {
    for (const incident of incidents) {
      await saveIncident(incident, organizationId);
    }
  }

  const graphs = incidents.map((incident) => buildAttackGraph(incident, allEvents));
  logger.info('attack graph stage complete', { graphCount: graphs.length });

  const stories = incidents.map((incident, idx) =>
    generateAttackStory(graphs[idx] ?? buildAttackGraph(incident, allEvents), incident, allEvents),
  );
  logger.info('story generation stage complete', { storyCount: stories.length });

  const impacts = incidents.map((incident) => analyzeImpact(incident, allEvents));
  logger.info('impact analysis stage complete', { impactCount: impacts.length });

  return { incidents, graphs, stories, impacts };
}
