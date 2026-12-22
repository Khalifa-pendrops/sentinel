import type { TelemetrySourceFreshness } from '@sentinel/db';

export type TelemetryHealthStatus = 'healthy' | 'degraded' | 'blind';
export type TelemetrySourceStatus = 'healthy' | 'stale';

export interface TelemetrySourceReport {
  sourceType: string;
  integrationId: string;
  lastIngestedAt: string | null;
  eventCount: number;
  ageMs: number | null;
  status: TelemetrySourceStatus;
}

export interface TelemetryGapReport {
  checkedAt: string;
  staleThresholdMs: number;
  overallStatus: TelemetryHealthStatus;
  sources: TelemetrySourceReport[];
  staleSources: TelemetrySourceReport[];
  missingDomains: Array<'application' | 'cloud'>;
  summary: string;
}

export interface EvaluateTelemetryGapsOptions {
  now?: Date;
  staleThresholdMs?: number;
}

const DEFAULT_STALE_THRESHOLD_MS = 60 * 60 * 1000;

export function evaluateTelemetryGaps(
  freshness: TelemetrySourceFreshness[],
  options?: EvaluateTelemetryGapsOptions,
): TelemetryGapReport {
  const now = options?.now ?? new Date();
  const nowMs = now.getTime();
  const staleThresholdMs = options?.staleThresholdMs ?? DEFAULT_STALE_THRESHOLD_MS;

  const sources: TelemetrySourceReport[] = freshness
    .map((row): TelemetrySourceReport => {
      const ageMs = row.lastIngestedAt !== null ? Math.max(0, nowMs - row.lastIngestedAt.getTime()) : null;
      const isStale = ageMs === null || ageMs > staleThresholdMs;
      return {
        sourceType: row.sourceType,
        integrationId: row.integrationId,
        lastIngestedAt: row.lastIngestedAt !== null ? row.lastIngestedAt.toISOString() : null,
        eventCount: row.eventCount,
        ageMs,
        status: isStale ? 'stale' : 'healthy',
      };
    })
    .sort((a, b) => a.sourceType.localeCompare(b.sourceType) || a.integrationId.localeCompare(b.integrationId));

  const staleSources = sources.filter((source) => source.status === 'stale');

  const hasHealthyApp = sources.some(
    (source) =>
      (source.sourceType === 'application' || source.sourceType === 'express' || source.sourceType === 'fastify') &&
      source.status === 'healthy',
  );
  const hasHealthyCloud = sources.some(
    (source) => (source.sourceType === 'gcp' || source.sourceType === 'cloud') && source.status === 'healthy',
  );

  const missingDomains: Array<'application' | 'cloud'> = [];
  if (!hasHealthyApp) {
    missingDomains.push('application');
  }
  if (!hasHealthyCloud) {
    missingDomains.push('cloud');
  }

  let overallStatus: TelemetryHealthStatus = 'healthy';
  if (sources.length === 0 || (!hasHealthyApp && !hasHealthyCloud)) {
    overallStatus = 'blind';
  } else if (staleSources.length > 0 || missingDomains.length > 0) {
    overallStatus = 'degraded';
  }

  const summary =
    overallStatus === 'healthy'
      ? 'Active telemetry received from both application and cloud domains within the freshness threshold.'
      : overallStatus === 'blind'
        ? 'No healthy application or cloud telemetry sources reported within the freshness threshold.'
        : 'Telemetry coverage is degraded: ' +
          staleSources.length +
          ' stale source(s), missing active domain(s): ' +
          (missingDomains.length > 0 ? missingDomains.join(', ') : 'none') +
          '.';

  return {
    checkedAt: now.toISOString(),
    staleThresholdMs,
    overallStatus,
    sources,
    staleSources,
    missingDomains,
    summary,
  };
}
