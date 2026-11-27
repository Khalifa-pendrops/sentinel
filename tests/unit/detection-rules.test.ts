import { describe, expect, it } from 'vitest';
import {
  authenticationFailureRule,
  authorizationDeniedRule,
  sensitiveEndpointAccessRule,
  unexpectedApiKeyRule,
  unexpectedIamMutationRule,
  unusedServiceActivationRule,
} from '../../packages/detection-engine/src/rules.js';
import { runDetection } from '../../packages/detection-engine/src/engine.js';
import { makeEvent } from '../fixtures/make-event.js';

describe('unexpectedApiKeyRule', () => {
  it('flags api_key.create as a confirmed detection', () => {
    const event = makeEvent({ id: 'evt_key', action: { type: 'api_key.create', category: 'iam' } });
    const detection = unexpectedApiKeyRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.evidenceLevel).toBe('confirmed');
    expect(detection?.sourceEventIds).toEqual(['evt_key']);
  });

  it('flags GCP CreateApiKey as a confirmed detection', () => {
    const event = makeEvent({
      id: 'evt_gcp_key',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: { type: 'google.api.apikeys.v2.ApiKeys.CreateApiKey', category: 'api_key' },
      outcome: { status: 'success' },
    });
    const detection = unexpectedApiKeyRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.evidenceLevel).toBe('confirmed');
    expect(detection?.sourceEventIds).toEqual(['evt_gcp_key']);
  });

  it('ignores unrelated actions', () => {
    expect(unexpectedApiKeyRule.evaluate(makeEvent())).toBeNull();
  });
});

describe('unexpectedIamMutationRule', () => {
  it('flags successful IAM SetIamPolicy as confirmed', () => {
    const event = makeEvent({
      id: 'evt_iam_1',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: {
        type: 'google.iam.v1.IAM.SetIamPolicy',
        category: 'iam',
        target: '//cloudresourcemanager.googleapis.com/projects/testbox-3cc16',
      },
      outcome: { status: 'success' },
    });
    const detection = unexpectedIamMutationRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.ruleId).toBe('unexpected-iam-change');
    expect(detection?.evidenceLevel).toBe('confirmed');
    expect(detection?.description).toContain('projects/testbox-3cc16');
  });

  it('flags blocked IAM SetIamPolicy as suspected', () => {
    const event = makeEvent({
      id: 'evt_iam_2',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: {
        type: 'google.iam.v1.IAM.SetIamPolicy',
        category: 'iam',
        target: 'projects/testbox-3cc16',
      },
      outcome: { status: 'blocked' },
    });
    const detection = unexpectedIamMutationRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.evidenceLevel).toBe('suspected');
  });

  it('ignores read-only IAM calls like GetIamPolicy', () => {
    const event = makeEvent({
      id: 'evt_iam_3',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: {
        type: 'google.iam.v1.IAM.GetIamPolicy',
        category: 'iam',
      },
      outcome: { status: 'success' },
    });
    expect(unexpectedIamMutationRule.evaluate(event)).toBeNull();
  });
});

describe('unusedServiceActivationRule', () => {
  it('flags successful service enablement as confirmed', () => {
    const event = makeEvent({
      id: 'evt_svc_1',
      source: { type: 'gcp', integrationId: 'testbox-3cc16' },
      action: {
        type: 'google.api.serviceusage.v1.ServiceUsage.EnableService',
        category: 'service_management',
        target: 'projects/testbox-3cc16/services/compute.googleapis.com',
      },
      outcome: { status: 'success' },
    });
    const detection = unusedServiceActivationRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.ruleId).toBe('unused-service-activation');
    expect(detection?.evidenceLevel).toBe('confirmed');
    expect(detection?.description).toContain('compute.googleapis.com');
  });

  it('ignores non-service management events', () => {
    const event = makeEvent({
      action: { type: 'compute.instances.get', category: 'cloud' },
      outcome: { status: 'success' },
    });
    expect(unusedServiceActivationRule.evaluate(event)).toBeNull();
  });
});

describe('sensitiveEndpointAccessRule', () => {
  it('flags successful access to /admin as confirmed', () => {
    const event = makeEvent({
      id: 'evt_admin',
      action: { type: 'http.request', category: 'http', target: '/admin/dashboard' },
      outcome: { status: 'success' },
    });
    const detection = sensitiveEndpointAccessRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.ruleId).toBe('sensitive-endpoint-access');
    expect(detection?.evidenceLevel).toBe('confirmed');
  });

  it('flags blocked access to /.env as suspected', () => {
    const event = makeEvent({
      id: 'evt_env',
      action: { type: 'http.request', category: 'http', target: '/.env' },
      outcome: { status: 'blocked' },
    });
    const detection = sensitiveEndpointAccessRule.evaluate(event);
    expect(detection).not.toBeNull();
    expect(detection?.evidenceLevel).toBe('suspected');
  });

  it('ignores ordinary application endpoints', () => {
    const event = makeEvent({
      action: { type: 'http.request', category: 'http', target: '/api/v1/products' },
      outcome: { status: 'success' },
    });
    expect(sensitiveEndpointAccessRule.evaluate(event)).toBeNull();
  });
});

describe('authenticationFailureRule', () => {
  it('flags a failed authentication as suspected, not confirmed', () => {
    const event = makeEvent({
      id: 'evt_login',
      action: { type: 'login', category: 'authentication' },
      outcome: { status: 'failure' },
    });
    const detection = authenticationFailureRule.evaluate(event);
    expect(detection?.evidenceLevel).toBe('suspected');
    expect(detection?.sourceEventIds).toEqual(['evt_login']);
  });

  it('ignores a successful authentication', () => {
    const event = makeEvent({ action: { type: 'login', category: 'authentication' } });
    expect(authenticationFailureRule.evaluate(event)).toBeNull();
  });

  it('ignores failures outside the authentication category', () => {
    const event = makeEvent({
      action: { type: 'http.request', category: 'http' },
      outcome: { status: 'failure' },
    });
    expect(authenticationFailureRule.evaluate(event)).toBeNull();
  });
});

describe('authorizationDeniedRule', () => {
  it('flags a denied authorization as suspected', () => {
    const event = makeEvent({
      id: 'evt_denied',
      action: { type: 'resource.read', category: 'authorization' },
      outcome: { status: 'blocked' },
    });
    const detection = authorizationDeniedRule.evaluate(event);
    expect(detection?.evidenceLevel).toBe('suspected');
    expect(detection?.sourceEventIds).toEqual(['evt_denied']);
  });

  it('ignores an allowed authorization', () => {
    const event = makeEvent({ action: { type: 'resource.read', category: 'authorization' } });
    expect(authorizationDeniedRule.evaluate(event)).toBeNull();
  });

  it('ignores blocked HTTP requests, since 4xx responses are deliberately not a signal', () => {
    const event = makeEvent({
      action: { type: 'http.request', category: 'http' },
      outcome: { status: 'blocked' },
    });
    expect(authorizationDeniedRule.evaluate(event)).toBeNull();
  });
});

describe('runDetection', () => {
  it('returns one detection per matching event in a mixed batch', () => {
    const events = [
      makeEvent({ id: 'evt_1', action: { type: 'api_key.create', category: 'iam' } }),
      makeEvent({ id: 'evt_2', action: { type: 'login', category: 'authentication' }, outcome: { status: 'failure' } }),
      makeEvent({ id: 'evt_3', action: { type: 'login', category: 'authentication' } }),
      makeEvent({ id: 'evt_4', action: { type: 'http.request', category: 'http' }, outcome: { status: 'failure' } }),
      makeEvent({ id: 'evt_5', action: { type: 'http.request', category: 'http' }, outcome: { status: 'blocked' } }),
      makeEvent({
        id: 'evt_6',
        source: { type: 'gcp', integrationId: 'testbox-3cc16' },
        action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam', target: 'projects/testbox-3cc16' },
        outcome: { status: 'success' },
      }),
      makeEvent({
        id: 'evt_7',
        action: { type: 'http.request', category: 'http', target: '/admin/settings' },
        outcome: { status: 'success' },
      }),
    ];
    const detections = runDetection(events);
    expect(detections.map((detection) => detection.ruleId).sort()).toEqual([
      'authentication-failure',
      'sensitive-endpoint-access',
      'unexpected-api-key-created',
      'unexpected-iam-change',
    ]);
  });

  it('returns nothing for an empty batch', () => {
    expect(runDetection([])).toEqual([]);
  });
});
