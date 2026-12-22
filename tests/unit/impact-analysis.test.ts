import { describe, expect, it } from 'vitest';
import { analyzeImpact } from '../../packages/attack-graph/src/index.js';
import type { CorrelatedIncident } from '../../packages/correlation-engine/src/index.js';
import { makeEvent } from '../fixtures/make-event.js';

describe('analyzeImpact', () => {
  it('scores cross-domain compromise as critical with broken containment and no visibility gaps', () => {
    const appEvent = makeEvent({
      id: 'evt_app_key',
      source: { type: 'application', integrationId: 'express-demo' },
      action: { type: 'api_key.create', category: 'api_key', target: '/api/v1/keys' },
      actor: { type: 'user', id: 'attacker@sentinel.internal' },
    });

    const gcpEvent = makeEvent({
      id: 'evt_gcp_iam',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
      actor: { type: 'service_account', id: 'sentinel-connector@testbox-3cc16.iam.gserviceaccount.com' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
    });

    const incident: CorrelatedIncident = {
      id: 'inc_flagship',
      detections: [
        {
          id: 'det_app',
          ruleId: 'unexpected-api-key-created',
          evidenceLevel: 'confirmed',
          description: 'API key creation event observed',
          sourceEventIds: ['evt_app_key'],
        },
        {
          id: 'det_gcp',
          ruleId: 'unexpected-iam-change',
          evidenceLevel: 'confirmed',
          description: 'IAM policy change on resource projects/testbox-3cc16',
          sourceEventIds: ['evt_gcp_iam'],
        },
      ],
      links: [
        {
          id: 'link_cross',
          type: 'cross_domain',
          detectionIds: ['det_app', 'det_gcp'],
          evidence: 'cross-domain progression',
        },
      ],
    };

    const impact = analyzeImpact(incident, [appEvent, gcpEvent]);
    expect(impact.impactLevel).toBe('critical');
    expect(impact.blastRadiusScore).toBe(90); // 40 IAM + 30 API key + 20 cross-domain
    expect(impact.crossDomainContainmentBroken).toBe(true);
    expect(impact.affectedDomains).toEqual(['application', 'cloud']);
    expect(impact.visibilityGaps).toHaveLength(0);
    expect(impact.exposedCapabilities.map((c) => c.category).sort()).toEqual([
      'credential_exposure',
      'privilege_escalation',
    ]);
    expect(impact.affectedAssets.some((a) => a.kind === 'service_account')).toBe(true);
    expect(impact.affectedAssets.some((a) => a.kind === 'cloud_project')).toBe(true);
    expect(impact.affectedAssets.some((a) => a.kind === 'endpoint')).toBe(true);
    expect(impact.recommendedPriorities[0]).toContain('bridging application and cloud');
  });

  it('does not inflate blast radius score for repeated identical IAM detections', () => {
    const gcpEvent1 = makeEvent({
      id: 'evt_iam_1',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
    });
    const gcpEvent2 = makeEvent({
      id: 'evt_iam_2',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
    });

    const incident: CorrelatedIncident = {
      id: 'inc_dup_iam',
      detections: [
        {
          id: 'det_1',
          ruleId: 'unexpected-iam-change',
          evidenceLevel: 'confirmed',
          description: 'IAM change 1',
          sourceEventIds: ['evt_iam_1'],
        },
        {
          id: 'det_2',
          ruleId: 'unexpected-iam-change',
          evidenceLevel: 'suspected',
          description: 'IAM change 2',
          sourceEventIds: ['evt_iam_2'],
        },
      ],
      links: [],
    };

    const impact = analyzeImpact(incident, [gcpEvent1, gcpEvent2]);
    expect(impact.blastRadiusScore).toBe(40);
    expect(impact.impactLevel).toBe('medium');
    expect(impact.exposedCapabilities).toHaveLength(1);
    expect(impact.exposedCapabilities[0]?.evidenceLevel).toBe('confirmed');
    expect(impact.exposedCapabilities[0]?.supportingDetectionIds).toEqual(['det_1', 'det_2']);
    expect(impact.visibilityGaps.some((g) => g.includes('application-layer telemetry'))).toBe(true);
  });

  it('reports cloud visibility gap for application-only incidents', () => {
    const appEvent = makeEvent({
      id: 'evt_app_only',
      source: { type: 'application', integrationId: 'express-demo' },
      action: { type: 'http.request', category: 'http', target: '/admin/secrets' },
    });

    const incident: CorrelatedIncident = {
      id: 'inc_app_only',
      detections: [
        {
          id: 'det_sens',
          ruleId: 'sensitive-endpoint-access',
          evidenceLevel: 'confirmed',
          description: 'Sensitive endpoint accessed',
          sourceEventIds: ['evt_app_only'],
        },
      ],
      links: [],
    };

    const impact = analyzeImpact(incident, [appEvent]);
    expect(impact.impactLevel).toBe('medium');
    expect(impact.blastRadiusScore).toBe(20);
    expect(impact.affectedDomains).toEqual(['application']);
    expect(impact.visibilityGaps.some((g) => g.includes('cloud-layer telemetry'))).toBe(true);
  });

  it('reports unknown impact when incident has no mapped detections or events', () => {
    const incident: CorrelatedIncident = {
      id: 'inc_empty',
      detections: [],
      links: [],
    };

    const impact = analyzeImpact(incident, []);
    expect(impact.impactLevel).toBe('unknown');
    expect(impact.blastRadiusScore).toBe(0);
    expect(impact.visibilityGaps.length).toBeGreaterThan(0);
    expect(impact.summary).toContain('Insufficient evidence');
  });

  it('flags missing event envelopes explicitly as visibility gaps', () => {
    const incident: CorrelatedIncident = {
      id: 'inc_missing_env',
      detections: [
        {
          id: 'det_missing',
          ruleId: 'authentication-failure',
          evidenceLevel: 'suspected',
          description: 'Failed login',
          sourceEventIds: ['evt_missing_1'],
        },
      ],
      links: [],
    };

    const impact = analyzeImpact(incident, []);
    expect(impact.impactLevel).toBe('low');
    expect(impact.blastRadiusScore).toBe(10);
    expect(impact.visibilityGaps.some((g) => g.includes('unavailable'))).toBe(true);
  });
});
