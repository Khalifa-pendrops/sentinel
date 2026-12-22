import { describe, expect, it } from 'vitest';
import { verifyRemediation } from '../../packages/attack-graph/src/index.js';
import type { CorrelatedIncident } from '../../packages/correlation-engine/src/index.js';
import type { SentinelEvent } from '../../packages/event-schema/src/index.js';
import { makeEvent } from '../fixtures/make-event.js';

interface Fixture {
  incident: CorrelatedIncident;
  incidentEvents: SentinelEvent[];
  endedAt: Date;
}

function makeIncidentFixture(): Fixture {
  const appRecon = makeEvent({
    id: 'evt_recon',
    source: { type: 'application', integrationId: 'express-demo' },
    action: { type: 'http.request', category: 'http', target: '/admin/credentials' },
    actor: { type: 'user', id: 'attacker@sentinel.internal' },
    timestamp: '2026-12-22T10:00:00.000Z',
  });
  const appKey = makeEvent({
    id: 'evt_key',
    source: { type: 'application', integrationId: 'express-demo' },
    action: { type: 'api_key.create', category: 'api_key', target: '/api/v1/keys' },
    actor: { type: 'user', id: 'attacker@sentinel.internal' },
    timestamp: '2026-12-22T10:01:00.000Z',
  });
  const gcpIam = makeEvent({
    id: 'evt_iam',
    source: { type: 'gcp', integrationId: 'testbox-3cc16' },
    action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
    actor: { type: 'service_account', id: 'sentinel-connector@testbox-3cc16.iam.gserviceaccount.com' },
    resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
    timestamp: '2026-12-22T10:02:00.000Z',
  });

  return {
    incident: {
      id: 'inc_rem_1',
      detections: [
        {
          id: 'det_recon',
          ruleId: 'sensitive-endpoint-access',
          evidenceLevel: 'confirmed',
          description: 'Sensitive endpoint access',
          sourceEventIds: ['evt_recon'],
        },
        {
          id: 'det_key',
          ruleId: 'unexpected-api-key-created',
          evidenceLevel: 'confirmed',
          description: 'API key creation',
          sourceEventIds: ['evt_key'],
        },
        {
          id: 'det_iam',
          ruleId: 'unexpected-iam-change',
          evidenceLevel: 'confirmed',
          description: 'IAM change',
          sourceEventIds: ['evt_iam'],
        },
      ],
      links: [],
    },
    incidentEvents: [appRecon, appKey, gcpIam],
    endedAt: new Date('2026-12-22T10:02:00.000Z'),
  };
}

describe('verifyRemediation', () => {
  it('returns unknown when no post-incident telemetry has been observed', () => {
    const { incident, incidentEvents } = makeIncidentFixture();
    const report = verifyRemediation(incident, incidentEvents, [], {
      now: new Date('2026-12-22T12:00:00.000Z'),
    });

    expect(report.overallStatus).toBe('unknown');
    expect(report.postIncidentEventCount).toBe(0);
    expect(report.checks.every((check) => check.status === 'unknown')).toBe(true);
  });

  it('returns pending when active telemetry exists but observation window is still open', () => {
    const { incident, incidentEvents } = makeIncidentFixture();
    const benignApp = makeEvent({
      id: 'evt_app_ok',
      source: { type: 'application', integrationId: 'express-demo' },
      action: { type: 'http.request', category: 'http', target: '/health' },
      actor: { type: 'user', id: 'legit@sentinel.internal' },
      timestamp: '2026-12-22T10:05:00.000Z',
    });
    const benignGcp = makeEvent({
      id: 'evt_gcp_ok',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.GetIamPolicy', category: 'iam' },
      actor: { type: 'user', id: 'auditor@sentinel.internal' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
      timestamp: '2026-12-22T10:06:00.000Z',
    });

    const report = verifyRemediation(incident, incidentEvents, [benignApp, benignGcp], {
      now: new Date('2026-12-22T10:08:00.000Z'), // only 6 min elapsed (< 15 min)
    });

    expect(report.overallStatus).toBe('pending');
    expect(report.checks.every((check) => check.status === 'pending')).toBe(true);
  });

  it('returns verified when active telemetry flows past the observation window with zero recurrence', () => {
    const { incident, incidentEvents } = makeIncidentFixture();
    const benignApp = makeEvent({
      id: 'evt_app_ok',
      source: { type: 'application', integrationId: 'express-demo' },
      action: { type: 'http.request', category: 'http', target: '/health' },
      actor: { type: 'user', id: 'legit@sentinel.internal' },
      timestamp: '2026-12-22T10:25:00.000Z',
    });
    const benignGcp = makeEvent({
      id: 'evt_gcp_ok',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.GetIamPolicy', category: 'iam' },
      actor: { type: 'user', id: 'auditor@sentinel.internal' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
      timestamp: '2026-12-22T10:26:00.000Z',
    });

    const report = verifyRemediation(incident, incidentEvents, [benignApp, benignGcp], {
      now: new Date('2026-12-22T10:30:00.000Z'), // 28 min elapsed (>= 15 min)
    });

    expect(report.overallStatus).toBe('verified');
    expect(report.postIncidentEventCount).toBe(2);
    expect(report.checks.every((check) => check.status === 'verified')).toBe(true);
  });

  it('flags regressed with exact evidence event IDs when compromised IAM mutation or actor recurs', () => {
    const { incident, incidentEvents } = makeIncidentFixture();
    const recurrenceIam = makeEvent({
      id: 'evt_iam_repeat',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
      actor: { type: 'service_account', id: 'sentinel-connector@testbox-3cc16.iam.gserviceaccount.com' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
      timestamp: '2026-12-22T10:25:00.000Z',
    });

    const report = verifyRemediation(incident, incidentEvents, [recurrenceIam], {
      now: new Date('2026-12-22T10:30:00.000Z'),
    });

    expect(report.overallStatus).toBe('regressed');
    const iamCheck = report.checks.find((check) => check.kind === 'iam_binding_stability');
    expect(iamCheck?.status).toBe('regressed');
    expect(iamCheck?.evidenceEventIds).toEqual(['evt_iam_repeat']);

    const actorCheck = report.checks.find((check) => check.kind === 'actor_containment');
    expect(actorCheck?.status).toBe('regressed');
    expect(actorCheck?.evidenceEventIds).toEqual(['evt_iam_repeat']);

    // Application telemetry was silent, so app checks must remain unknown (never falsely verified)
    const appKeyCheck = report.checks.find((check) => check.kind === 'api_key_activity');
    expect(appKeyCheck?.status).toBe('unknown');
  });
});
