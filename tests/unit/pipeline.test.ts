import { describe, expect, it } from 'vitest';
import type { Detection, EventHistory, BaselineHistory } from '../../packages/detection-engine/src/index.js';
import { runPipeline } from '../../apps/workers/src/pipeline.js';
import type { RecentDetectionsProvider } from '../../apps/workers/src/history.js';
import { makeEvent } from '../fixtures/make-event.js';

const mockHistory: EventHistory = {
  countRecent: async () => 0,
};

const mockBaselineHistory: BaselineHistory = {
  countBaseline: async () => 0,
};

describe('runPipeline', () => {
  it('throws when given an empty event batch', async () => {
    await expect(runPipeline([])).rejects.toThrow('cannot run pipeline on an empty event batch');
  });

  it('throws when an event batch mixes multiple organizations', async () => {
    const events = [
      makeEvent({ organizationId: 'org_1' }),
      makeEvent({ organizationId: 'org_2' }),
    ];
    await expect(runPipeline(events, { saveResults: false })).rejects.toThrow(
      'refusing to process mixed-organization batch',
    );
  });

  it('runs detection and creates no incident if only single isolated detection occurs', async () => {
    const event = makeEvent({
      organizationId: 'org_test',
      action: { type: 'api_key.create', category: 'api_key' },
    });

    const mockRecent: RecentDetectionsProvider = {
      getRecent: async () => ({ detections: [], events: [] }),
    };

    const result = await runPipeline([event], {
      saveResults: false,
      eventHistory: mockHistory,
      baselineHistory: mockBaselineHistory,
      recentProvider: mockRecent,
    });

    expect(result.incidents).toHaveLength(0);
    expect(result.graphs).toHaveLength(0);
  });

  it('statefully correlates prior application detection with new cloud detection across domains', async () => {
    const priorAppEvent = makeEvent({
      id: 'evt_app_prior',
      organizationId: 'org_flagship',
      source: { type: 'application', integrationId: 'api-service' },
      action: { type: 'api_key.create', category: 'api_key' },
      actor: { type: 'user', id: 'compromised-account@sentinel.internal' },
      timestamp: '2026-11-27T12:00:00.000Z',
    });

    const priorDetection: Detection = {
      id: 'det_app_prior',
      ruleId: 'unexpected-api-key-created',
      evidenceLevel: 'confirmed',
      description: 'API key creation event observed',
      sourceEventIds: ['evt_app_prior'],
    };

    const mockRecentProvider: RecentDetectionsProvider = {
      getRecent: async (orgId: string) => {
        expect(orgId).toBe('org_flagship');
        return {
          detections: [priorDetection],
          events: [priorAppEvent],
        };
      },
    };

    // Incoming GCP event 2 minutes later
    const incomingGcpEvent = makeEvent({
      id: 'evt_gcp_incoming',
      organizationId: 'org_flagship',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: {
        type: 'google.iam.v1.IAM.SetIamPolicy',
        category: 'iam',
        target: '//cloudresourcemanager.googleapis.com/projects/testbox-3cc16',
      },
      outcome: { status: 'success' },
      actor: { type: 'service_account', id: 'service-acc@testbox-3cc16.iam.gserviceaccount.com' },
      timestamp: '2026-11-27T12:02:00.000Z',
    });

    const result = await runPipeline([incomingGcpEvent], {
      saveResults: false,
      eventHistory: mockHistory,
      baselineHistory: mockBaselineHistory,
      recentProvider: mockRecentProvider,
    });

    expect(result.incidents).toHaveLength(1);
    const incident = result.incidents[0]!;
    expect(incident.detections).toHaveLength(2);

    const crossDomainLink = incident.links.find((l) => l.type === 'cross_domain');
    expect(crossDomainLink).toBeDefined();

    expect(result.graphs).toHaveLength(1);
    const graph = result.graphs[0]!;
    expect(graph.incidentId).toBe(incident.id);
    expect(graph.nodes.some((n) => n.id === 'det_app_prior')).toBe(true);
    expect(graph.nodes.some((n) => n.type === 'actor')).toBe(true);

    expect(result.stories).toHaveLength(1);
    const story = result.stories[0]!;
    expect(story.incidentId).toBe(incident.id);
    expect(story.severity).toBe('critical');
    expect(story.narrativeMarkdown).toContain('Cross-Domain Compromise');
  });
});

