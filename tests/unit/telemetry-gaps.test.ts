import { describe, expect, it } from 'vitest';
import { evaluateTelemetryGaps } from '../../apps/api/src/telemetry.js';

describe('evaluateTelemetryGaps', () => {
  const now = new Date('2026-12-22T12:00:00.000Z');
  const staleThresholdMs = 60 * 60 * 1000;

  it('reports blind when no telemetry sources exist', () => {
    const report = evaluateTelemetryGaps([], { now, staleThresholdMs });
    expect(report.overallStatus).toBe('blind');
    expect(report.missingDomains).toEqual(['application', 'cloud']);
  });

  it('reports healthy when both application and cloud domains are fresh', () => {
    const report = evaluateTelemetryGaps(
      [
        {
          sourceType: 'application',
          integrationId: 'express-demo',
          lastIngestedAt: new Date('2026-12-22T11:45:00.000Z'),
          eventCount: 25,
        },
        {
          sourceType: 'gcp',
          integrationId: 'testbox-3cc16',
          lastIngestedAt: new Date('2026-12-22T11:30:00.000Z'),
          eventCount: 12,
        },
      ],
      { now, staleThresholdMs },
    );

    expect(report.overallStatus).toBe('healthy');
    expect(report.staleSources).toHaveLength(0);
    expect(report.missingDomains).toHaveLength(0);
  });

  it('reports degraded when one domain goes stale', () => {
    const report = evaluateTelemetryGaps(
      [
        {
          sourceType: 'application',
          integrationId: 'express-demo',
          lastIngestedAt: new Date('2026-12-22T11:50:00.000Z'),
          eventCount: 25,
        },
        {
          sourceType: 'gcp',
          integrationId: 'testbox-3cc16',
          lastIngestedAt: new Date('2026-12-22T09:00:00.000Z'),
          eventCount: 12,
        },
      ],
      { now, staleThresholdMs },
    );

    expect(report.overallStatus).toBe('degraded');
    expect(report.staleSources).toHaveLength(1);
    expect(report.staleSources[0]?.integrationId).toBe('testbox-3cc16');
    expect(report.missingDomains).toEqual(['cloud']);
  });

  it('reports blind when all sources are stale', () => {
    const report = evaluateTelemetryGaps(
      [
        {
          sourceType: 'application',
          integrationId: 'express-demo',
          lastIngestedAt: new Date('2026-12-21T10:00:00.000Z'),
          eventCount: 10,
        },
      ],
      { now, staleThresholdMs },
    );

    expect(report.overallStatus).toBe('blind');
    expect(report.staleSources).toHaveLength(1);
    expect(report.missingDomains).toEqual(['application', 'cloud']);
  });
});
