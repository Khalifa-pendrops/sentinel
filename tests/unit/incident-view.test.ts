import { describe, expect, it } from 'vitest';
import type { IncidentWithDetails } from '../../packages/db/src/index.js';
import { buildIncidentDetail, buildIncidentSummary } from '../../apps/api/src/incident-view.js';
import { makeEvent } from '../fixtures/make-event.js';

describe('incident-view', () => {
  it('reconstructs cross-domain incident summary and detail with attack graph and story', () => {
    const appEvent = makeEvent({
      id: 'evt_app_1',
      organizationId: 'org_1',
      source: { type: 'application', integrationId: 'express-demo' },
      action: { type: 'api_key.create', category: 'api_key', target: '/api/v1/keys' },
      actor: { type: 'user', id: 'compromised@sentinel.internal' },
      timestamp: '2026-11-27T12:00:00.000Z',
    });

    const gcpEvent = makeEvent({
      id: 'evt_gcp_1',
      organizationId: 'org_1',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
      actor: { type: 'service_account', id: 'compromised@sentinel.internal' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
      timestamp: '2026-11-27T12:01:30.000Z',
    });

    const record: IncidentWithDetails = {
      id: 'incident_cross_domain',
      organizationId: 'org_1',
      createdAt: new Date('2026-11-27T12:02:00.000Z'),
      detections: [
        {
          id: 'det_1',
          ruleId: 'unexpected-api-key-created',
          evidenceLevel: 'confirmed',
          description: 'API key creation event observed',
          sourceEventIds: ['evt_app_1'],
        },
        {
          id: 'det_2',
          ruleId: 'unexpected-iam-change',
          evidenceLevel: 'confirmed',
          description: 'IAM policy change on resource projects/testbox-3cc16',
          sourceEventIds: ['evt_gcp_1'],
        },
      ],
      events: [appEvent, gcpEvent],
    };

    const summary = buildIncidentSummary(record);
    expect(summary.id).toBe('incident_cross_domain');
    expect(summary.severity).toBe('critical');
    expect(summary.hasCrossDomain).toBe(true);
    expect(summary.detectionCount).toBe(2);
    expect(summary.eventCount).toBe(2);
    expect(summary.evidenceSummary.confirmed).toBe(2);
    expect(summary.impactLevel).toBe('critical');
    expect(summary.blastRadiusScore).toBe(90);
    expect(summary.crossDomainContainmentBroken).toBe(true);
    expect(summary.affectedDomains).toEqual(['application', 'cloud']);
    expect(summary.actors).toContain('compromised@sentinel.internal');
    expect(summary.resources).toContain('projects/testbox-3cc16');

    const detail = buildIncidentDetail(record);
    expect(detail.id).toBe('incident_cross_domain');
    expect(detail.links.some((link) => link.type === 'cross_domain')).toBe(true);
    expect(detail.attackGraph.nodes.some((node) => node.type === 'actor')).toBe(true);
    expect(detail.attackGraph.nodes.some((node) => node.type === 'resource')).toBe(true);
    expect(detail.attackStory.timeline).toHaveLength(2);
    expect(detail.attackStory.narrativeMarkdown).toContain('Cross-Domain Compromise');
    expect(detail.attackStory.recommendedRemediation.length).toBeGreaterThan(0);
    expect(detail.impact.impactLevel).toBe('critical');
    expect(detail.impact.visibilityGaps).toHaveLength(0);
  });

  it('preserves incident metadata and detections even when event envelopes are missing', () => {
    const record: IncidentWithDetails = {
      id: 'incident_sparse',
      organizationId: 'org_1',
      createdAt: new Date('2026-11-27T12:05:00.000Z'),
      detections: [
        {
          id: 'det_only',
          ruleId: 'authentication-failure',
          evidenceLevel: 'suspected',
          description: 'Failed authentication attempt observed',
          sourceEventIds: ['evt_missing'],
        },
      ],
      events: [],
    };

    const detail = buildIncidentDetail(record);
    expect(detail.id).toBe('incident_sparse');
    expect(detail.detections).toHaveLength(1);
    expect(detail.links).toHaveLength(0);
    expect(detail.attackStory.severity).toBe('medium');
    expect(detail.attackStory.evidenceSummary.suspected).toBe(1);
    expect(detail.attackStory.timeline).toHaveLength(0);
    expect(detail.impact.impactLevel).toBe('low');
    expect(detail.impact.visibilityGaps.length).toBeGreaterThan(0);
  });
});
