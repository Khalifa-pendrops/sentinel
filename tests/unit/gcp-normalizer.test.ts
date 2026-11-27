import { describe, expect, it, vi } from 'vitest';
import {
  buildAuditLogFilter,
  forwardGcpEventsToIngestion,
  normalizeGcpAuditLog,
  pollApiKeyActivity,
  pollIamChanges,
  type GcpAuditLogEntry,
} from '../../connectors/gcp/src/index.js';

describe('normalizeGcpAuditLog', () => {
  it('normalizes an IAM SetIamPolicy audit log from a human user', () => {
    const rawLog: GcpAuditLogEntry = {
      insertId: 'log-iam-123',
      timestamp: '2026-11-27T10:00:00.000Z',
      protoPayload: {
        serviceName: 'iam.googleapis.com',
        methodName: 'google.iam.v1.IAM.SetIamPolicy',
        resourceName: 'projects/testbox-3cc16',
        authenticationInfo: {
          principalEmail: 'admin@company.com',
        },
        requestMetadata: {
          callerIp: '198.51.100.42',
          callerSuppliedUserAgent: 'gcloud-cli/450.0.0',
        },
        status: {
          code: 0,
        },
        request: {
          policy: {
            bindings: [
              {
                role: 'roles/owner',
                members: ['user:attacker@external.com'],
              },
            ],
          },
        },
      },
      resource: {
        type: 'project',
        labels: {
          project_id: 'testbox-3cc16',
        },
      },
    };

    const event = normalizeGcpAuditLog(rawLog, 'testbox-3cc16');

    expect(event.id).toBe('gcp_log-iam-123');
    expect(event.timestamp).toBe('2026-11-27T10:00:00.000Z');
    expect(event.source.type).toBe('gcp');
    expect(event.source.integrationId).toBe('testbox-3cc16');
    expect(event.actor?.type).toBe('user');
    expect(event.actor?.id).toBe('admin@company.com');
    expect(event.action.type).toBe('google.iam.v1.IAM.SetIamPolicy');
    expect(event.action.category).toBe('iam');
    expect(event.action.target).toBe('projects/testbox-3cc16');
    expect(event.outcome.status).toBe('success');
    expect(event.confidence).toBe(1.0);
    expect(event.request?.sourceIp).toBe('198.51.100.42');
    expect(event.request?.userAgent).toBe('gcloud-cli/450.0.0');
    expect(event.payload['serviceName']).toBe('iam.googleapis.com');
    expect(event.payload['request']).toBeDefined();
  });

  it('normalizes a service account API key creation log', () => {
    const rawLog: GcpAuditLogEntry = {
      insertId: 'log-apikey-456',
      timestamp: '2026-11-27T10:05:00.000Z',
      protoPayload: {
        serviceName: 'apikeys.googleapis.com',
        methodName: 'google.api.apikeys.v2.ApiKeys.CreateApiKey',
        resourceName: 'projects/testbox-3cc16/locations/global/keys/key-1',
        authenticationInfo: {
          principalEmail: 'sentinel-connector@testbox-3cc16.iam.gserviceaccount.com',
        },
        status: {
          code: 0,
        },
      },
    };

    const event = normalizeGcpAuditLog(rawLog, 'testbox-3cc16');

    expect(event.source.type).toBe('gcp');
    expect(event.actor?.type).toBe('service_account');
    expect(event.actor?.id).toBe('sentinel-connector@testbox-3cc16.iam.gserviceaccount.com');
    expect(event.action.category).toBe('api_key');
    expect(event.outcome.status).toBe('success');
  });

  it('translates permission denied error code 7 to blocked status', () => {
    const rawLog: GcpAuditLogEntry = {
      insertId: 'log-storage-denied',
      protoPayload: {
        serviceName: 'storage.googleapis.com',
        methodName: 'storage.objects.get',
        resourceName: 'projects/_/buckets/confidential-data/objects/secrets.json',
        authenticationInfo: {
          principalEmail: 'suspicious-app@testbox-3cc16.iam.gserviceaccount.com',
        },
        status: {
          code: 7,
          message: 'Permission denied on resource',
        },
      },
    };

    const event = normalizeGcpAuditLog(rawLog, 'testbox-3cc16');

    expect(event.action.category).toBe('storage');
    expect(event.outcome.status).toBe('blocked');
    expect(event.payload['errorMessage']).toBe('Permission denied on resource');
  });

  it('handles sparse and missing fields safely with fallbacks', () => {
    const rawLog: GcpAuditLogEntry = {};
    const event = normalizeGcpAuditLog(rawLog, 'testbox-3cc16');

    expect(event.id).toMatch(/^evt_/);
    expect(event.source.type).toBe('gcp');
    expect(event.source.integrationId).toBe('testbox-3cc16');
    expect(event.action.type).toBe('gcp.unknown');
    expect(event.action.category).toBe('cloud');
    expect(event.outcome.status).toBe('success');
    expect(event.actor).toBeUndefined();
    expect(event.confidence).toBe(1.0);
  });

  it('builds valid Cloud Logging query filters', () => {
    const filter = buildAuditLogFilter({
      since: new Date('2026-11-27T00:00:00.000Z'),
      services: ['iam.googleapis.com', 'apikeys.googleapis.com'],
    });

    expect(filter).toContain('logName:"cloudaudit.googleapis.com"');
    expect(filter).toContain('timestamp >= "2026-11-27T00:00:00.000Z"');
    expect(filter).toContain('protoPayload.serviceName="iam.googleapis.com"');
    expect(filter).toContain('protoPayload.serviceName="apikeys.googleapis.com"');
  });

  it('filters IAM and API key audit logs properly', () => {
    const entries: GcpAuditLogEntry[] = [
      {
        insertId: '1',
        protoPayload: { serviceName: 'iam.googleapis.com', methodName: 'SetIamPolicy' },
      },
      {
        insertId: '2',
        protoPayload: { serviceName: 'apikeys.googleapis.com', methodName: 'CreateApiKey' },
      },
      {
        insertId: '3',
        protoPayload: { serviceName: 'compute.googleapis.com', methodName: 'instances.insert' },
      },
    ];

    const iamEvents = pollIamChanges({ projectId: 'testbox-3cc16' }, entries);
    expect(iamEvents).toHaveLength(1);
    expect(iamEvents[0]?.action.type).toBe('SetIamPolicy');

    const apiKeyEvents = pollApiKeyActivity({ projectId: 'testbox-3cc16' }, entries);
    expect(apiKeyEvents).toHaveLength(1);
    expect(apiKeyEvents[0]?.action.type).toBe('CreateApiKey');
  });

  describe('forwardGcpEventsToIngestion', () => {
    it('returns zeroes for empty event list', async () => {
      const res = await forwardGcpEventsToIngestion([], { projectId: 'p1', apiKey: 'k1' });
      expect(res).toEqual({ accepted: 0, failed: 0 });
    });

    it('fails when apiKey is missing', async () => {
      const event = normalizeGcpAuditLog({}, 'p1');
      const res = await forwardGcpEventsToIngestion([event], { projectId: 'p1' });
      expect(res).toEqual({ accepted: 0, failed: 1 });
    });

    it('successfully forwards events when ingestion accepts with 202', async () => {
      const event = normalizeGcpAuditLog({ insertId: '1' }, 'p1');
      const fetchSpy = vi.fn().mockResolvedValue({
        status: 202,
        ok: true,
      });
      vi.stubGlobal('fetch', fetchSpy);

      const res = await forwardGcpEventsToIngestion([event], {
        projectId: 'p1',
        apiKey: 'key_123',
        ingestionUrl: 'http://localhost:8080',
      });

      expect(res).toEqual({ accepted: 1, failed: 0 });
      expect(fetchSpy).toHaveBeenCalledWith(
        'http://localhost:8080/v1/events',
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            'x-sentinel-api-key': 'key_123',
          }),
        }),
      );

      vi.unstubAllGlobals();
    });

    it('handles network error gracefully', async () => {
      const event = normalizeGcpAuditLog({ insertId: '1' }, 'p1');
      vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Connection refused')));

      const res = await forwardGcpEventsToIngestion([event], {
        projectId: 'p1',
        apiKey: 'key_123',
      });

      expect(res).toEqual({ accepted: 0, failed: 1 });
      vi.unstubAllGlobals();
    });
  });
});
