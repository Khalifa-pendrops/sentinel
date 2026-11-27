import { describe, expect, it } from 'vitest';
import type { Detection } from '../../packages/detection-engine/src/types.js';
import type { CorrelatedIncident } from '../../packages/correlation-engine/src/types.js';
import { buildAttackGraph } from '../../packages/attack-graph/src/build-graph.js';
import { generateAttackStory } from '../../packages/attack-graph/src/story.js';
import { makeEvent } from '../fixtures/make-event.js';

describe('generateAttackStory', () => {
  it('generates a complete, evidence-backed narrative for a cross-domain incident', () => {
    const appEvent = makeEvent({
      id: 'evt_app',
      source: { type: 'application', integrationId: 'ecommerce-api' },
      action: { type: 'api_key.create', category: 'api_key', target: '/api/v1/keys' },
      actor: { type: 'user', id: 'compromised-dev@sentinel.internal' },
      timestamp: '2026-11-27T12:00:00.000Z',
    });

    const cloudEvent = makeEvent({
      id: 'evt_cloud',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: {
        type: 'google.iam.v1.IAM.SetIamPolicy',
        category: 'iam',
        target: '//cloudresourcemanager.googleapis.com/projects/testbox-3cc16',
      },
      outcome: { status: 'success' },
      actor: { type: 'service_account', id: 'service-acc@testbox-3cc16.iam.gserviceaccount.com' },
      timestamp: '2026-11-27T12:02:15.000Z',
    });

    const det1: Detection = {
      id: 'det_1',
      ruleId: 'unexpected-api-key-created',
      evidenceLevel: 'confirmed',
      description: 'API key creation event observed',
      sourceEventIds: ['evt_app'],
    };

    const det2: Detection = {
      id: 'det_2',
      ruleId: 'unexpected-iam-change',
      evidenceLevel: 'confirmed',
      description: 'IAM policy change on resource testbox-3cc16',
      sourceEventIds: ['evt_cloud'],
    };

    const incident: CorrelatedIncident = {
      id: 'inc_flagship',
      detections: [det1, det2],
      links: [
        {
          id: 'link_time',
          type: 'time_window',
          detectionIds: ['det_1', 'det_2'],
          evidence: 'events within time window: evt_app and evt_cloud',
        },
        {
          id: 'link_cross',
          type: 'cross_domain',
          detectionIds: ['det_1', 'det_2'],
          evidence: 'cross-domain progression from application to cloud',
        },
      ],
    };

    const events = [appEvent, cloudEvent];
    const graph = buildAttackGraph(incident, events);
    const story = generateAttackStory(graph, incident, events);

    expect(story.incidentId).toBe('inc_flagship');
    expect(story.severity).toBe('critical');
    expect(story.evidenceSummary.confirmed).toBe(2);
    expect(story.evidenceSummary.suspected).toBe(0);

    expect(story.timeline).toHaveLength(2);
    expect(story.timeline[0]?.domain).toBe('application');
    expect(story.timeline[1]?.domain).toBe('cloud');
    expect(story.actors).toContain('compromised-dev@sentinel.internal');
    expect(story.actors).toContain('service-acc@testbox-3cc16.iam.gserviceaccount.com');

    expect(story.recommendedRemediation.some((r) => r.toLowerCase().includes('revoke'))).toBe(true);
    expect(story.recommendedRemediation.some((r) => r.toLowerCase().includes('iam'))).toBe(true);

    expect(story.narrativeMarkdown).toContain('# Incident Report:');
    expect(story.narrativeMarkdown).toContain('### Executive Summary');
    expect(story.narrativeMarkdown).toContain('### Chronological Attack Progression');
    expect(story.narrativeMarkdown).toContain('### Immediate Remediation Actions');
    expect(story.narrativeMarkdown).toContain('CRITICAL');
  });
});
