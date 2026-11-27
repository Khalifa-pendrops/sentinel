import { describe, expect, it } from 'vitest';
import type { Detection } from '../../packages/detection-engine/src/types.js';
import { correlateDetections } from '../../packages/correlation-engine/src/correlate.js';
import { makeEvent } from '../fixtures/make-event.js';

describe('correlation-engine', () => {
  it('links two detections from the same source event as shared_trace', () => {
    const event = makeEvent({ id: 'evt_shared' });
    const det1: Detection = {
      id: 'det_1',
      ruleId: 'rule_1',
      evidenceLevel: 'confirmed',
      description: 'First detection',
      sourceEventIds: ['evt_shared'],
    };
    const det2: Detection = {
      id: 'det_2',
      ruleId: 'rule_2',
      evidenceLevel: 'suspected',
      description: 'Second detection',
      sourceEventIds: ['evt_shared'],
    };

    const incidents = correlateDetections([det1, det2], [event]);
    expect(incidents).toHaveLength(1);
    const incident = incidents[0];
    expect(incident?.detections).toHaveLength(2);
    expect(incident?.links.some((l) => l.type === 'shared_trace')).toBe(true);
  });

  it('links detections with a shared actor', () => {
    const event1 = makeEvent({
      id: 'evt_1',
      actor: { type: 'user', id: 'attacker@example.com' },
      timestamp: '2026-11-27T10:00:00.000Z',
    });
    const event2 = makeEvent({
      id: 'evt_2',
      actor: { type: 'user', id: 'attacker@example.com' },
      timestamp: '2026-11-27T10:30:00.000Z', // 30 mins apart, outside 5m time window
    });
    const det1: Detection = {
      id: 'det_1',
      ruleId: 'rule_1',
      evidenceLevel: 'confirmed',
      description: 'Det 1',
      sourceEventIds: ['evt_1'],
    };
    const det2: Detection = {
      id: 'det_2',
      ruleId: 'rule_2',
      evidenceLevel: 'confirmed',
      description: 'Det 2',
      sourceEventIds: ['evt_2'],
    };

    const incidents = correlateDetections([det1, det2], [event1, event2]);
    expect(incidents).toHaveLength(1);
    const link = incidents[0]?.links.find((l) => l.type === 'shared_actor');
    expect(link).toBeDefined();
    expect(link?.evidence).toContain('attacker@example.com');
  });

  it('links detections with a shared resource', () => {
    const event1 = makeEvent({
      id: 'evt_1',
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
      timestamp: '2026-11-27T10:00:00.000Z',
    });
    const event2 = makeEvent({
      id: 'evt_2',
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
      timestamp: '2026-11-27T10:45:00.000Z',
    });
    const det1: Detection = {
      id: 'det_1',
      ruleId: 'rule_1',
      evidenceLevel: 'confirmed',
      description: 'Det 1',
      sourceEventIds: ['evt_1'],
    };
    const det2: Detection = {
      id: 'det_2',
      ruleId: 'rule_2',
      evidenceLevel: 'confirmed',
      description: 'Det 2',
      sourceEventIds: ['evt_2'],
    };

    const incidents = correlateDetections([det1, det2], [event1, event2]);
    expect(incidents).toHaveLength(1);
    const link = incidents[0]?.links.find((l) => l.type === 'shared_resource');
    expect(link).toBeDefined();
    expect(link?.evidence).toContain('projects/testbox-3cc16');
  });

  it('links detections within 5-minute time window and identifies cross-domain correlation', () => {
    const appEvent = makeEvent({
      id: 'evt_app',
      source: { type: 'application', integrationId: 'app-service' },
      action: { type: 'api_key.create', category: 'api_key' },
      actor: { type: 'user', id: 'compromised-user@test.org' },
      timestamp: '2026-11-27T12:00:00.000Z',
    });
    const cloudEvent = makeEvent({
      id: 'evt_cloud',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
      actor: { type: 'service_account', id: 'service-acc@testbox-3cc16.iam.gserviceaccount.com' },
      timestamp: '2026-11-27T12:02:30.000Z', // 2.5 minutes later
    });

    const det1: Detection = {
      id: 'det_app',
      ruleId: 'unexpected-api-key-created',
      evidenceLevel: 'confirmed',
      description: 'API key creation event observed',
      sourceEventIds: ['evt_app'],
    };
    const det2: Detection = {
      id: 'det_cloud',
      ruleId: 'unexpected-iam-change',
      evidenceLevel: 'confirmed',
      description: 'IAM policy change on resource testbox-3cc16',
      sourceEventIds: ['evt_cloud'],
    };

    const incidents = correlateDetections([det1, det2], [appEvent, cloudEvent]);
    expect(incidents).toHaveLength(1);
    const incident = incidents[0]!;
    expect(incident.detections).toHaveLength(2);

    const timeLink = incident.links.find((l) => l.type === 'time_window');
    expect(timeLink).toBeDefined();

    const crossDomainLink = incident.links.find((l) => l.type === 'cross_domain');
    expect(crossDomainLink).toBeDefined();
    expect(crossDomainLink?.evidence).toContain('application');
    expect(crossDomainLink?.evidence).toContain('gcp');
  });

  it('filters unlinked detections so they are not bundled into unrelated incidents', () => {
    const event1 = makeEvent({
      id: 'evt_1',
      actor: { type: 'user', id: 'user-a' },
      timestamp: '2026-11-27T10:00:00.000Z',
    });
    const event2 = makeEvent({
      id: 'evt_2',
      actor: { type: 'user', id: 'user-a' },
      timestamp: '2026-11-27T10:01:00.000Z',
    });
    const event3 = makeEvent({
      id: 'evt_unrelated',
      actor: { type: 'user', id: 'user-isolated' },
      timestamp: '2026-11-27T18:00:00.000Z', // hours later
    });

    const det1: Detection = {
      id: 'det_1',
      ruleId: 'rule_1',
      evidenceLevel: 'confirmed',
      description: 'Det 1',
      sourceEventIds: ['evt_1'],
    };
    const det2: Detection = {
      id: 'det_2',
      ruleId: 'rule_2',
      evidenceLevel: 'confirmed',
      description: 'Det 2',
      sourceEventIds: ['evt_2'],
    };
    const det3: Detection = {
      id: 'det_3',
      ruleId: 'rule_3',
      evidenceLevel: 'suspected',
      description: 'Det 3 Unrelated',
      sourceEventIds: ['evt_unrelated'],
    };

    const incidents = correlateDetections([det1, det2, det3], [event1, event2, event3]);
    expect(incidents).toHaveLength(1);
    expect(incidents[0]?.detections.map((d) => d.id).sort()).toEqual(['det_1', 'det_2']);
  });

  it('returns empty array when detections share no link criteria', () => {
    const event1 = makeEvent({
      id: 'evt_1',
      actor: { type: 'user', id: 'user-a' },
      timestamp: '2026-11-27T10:00:00.000Z',
    });
    const event2 = makeEvent({
      id: 'evt_2',
      actor: { type: 'user', id: 'user-b' },
      timestamp: '2026-11-27T18:00:00.000Z',
    });

    const det1: Detection = {
      id: 'det_1',
      ruleId: 'rule_1',
      evidenceLevel: 'confirmed',
      description: 'Det 1',
      sourceEventIds: ['evt_1'],
    };
    const det2: Detection = {
      id: 'det_2',
      ruleId: 'rule_2',
      evidenceLevel: 'confirmed',
      description: 'Det 2',
      sourceEventIds: ['evt_2'],
    };

    expect(correlateDetections([det1, det2], [event1, event2])).toEqual([]);
  });
});
