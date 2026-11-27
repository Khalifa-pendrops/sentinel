import { generateId } from '@sentinel/shared';
import type { ClientEvent, OutcomeStatus } from '@sentinel/event-schema';
import type { GcpAuditLogEntry } from './types.js';

function resolveActorType(email: string | undefined): 'service_account' | 'user' | 'system' {
  if (email === undefined || email.length === 0) {
    return 'system';
  }
  if (email.endsWith('.gserviceaccount.com') || email.includes('serviceAccount:')) {
    return 'service_account';
  }
  return 'user';
}

function resolveActionCategory(methodName: string, serviceName: string | undefined): string {
  const method = methodName.toLowerCase();
  const service = (serviceName ?? '').toLowerCase();

  if (method.includes('iam') || service.includes('iam') || method.includes('setiampolicy')) {
    return 'iam';
  }
  if (method.includes('apikey') || service.includes('apikeys')) {
    return 'api_key';
  }
  if (method.includes('storage') || service.includes('storage')) {
    return 'storage';
  }
  if (method.includes('serviceusage') || service.includes('serviceusage') || method.includes('enableservice')) {
    return 'service_management';
  }
  return 'cloud';
}

function resolveOutcomeStatus(code: number | undefined): OutcomeStatus {
  if (code === undefined || code === 0) {
    return 'success';
  }
  // GCP canonical error codes: 7 = PERMISSION_DENIED
  if (code === 7) {
    return 'blocked';
  }
  return 'failure';
}

export function normalizeGcpAuditLog(entry: GcpAuditLogEntry, projectId: string): ClientEvent {
  const payload = entry.protoPayload;
  const principalEmail = payload?.authenticationInfo?.principalEmail;
  const methodName = payload?.methodName ?? 'gcp.unknown';
  const serviceName = payload?.serviceName;
  const resourceName = payload?.resourceName ?? entry.resource?.labels?.['project_id'] ?? projectId;
  const statusCode = payload?.status?.code;

  const actorType = resolveActorType(principalEmail);
  const actionCategory = resolveActionCategory(methodName, serviceName);
  const outcomeStatus = resolveOutcomeStatus(statusCode);

  const callerIp = payload?.requestMetadata?.callerIp;
  const userAgent = payload?.requestMetadata?.callerSuppliedUserAgent;

  const clientEvent: ClientEvent = {
    id: entry.insertId ? 'gcp_' + entry.insertId : generateId('evt'),
    timestamp: entry.timestamp ?? new Date().toISOString(),
    source: {
      type: 'gcp',
      integrationId: projectId,
    },
    action: {
      type: methodName,
      category: actionCategory,
      target: resourceName,
    },
    outcome: {
      status: outcomeStatus,
    },
    confidence: 1.0,
    payload: {
      serviceName: serviceName ?? 'unknown',
      methodName,
      resourceName,
      ...(payload?.request !== undefined ? { request: payload.request } : {}),
      ...(payload?.status?.message !== undefined ? { errorMessage: payload.status.message } : {}),
    },
  };

  if (principalEmail !== undefined) {
    clientEvent.actor = {
      type: actorType,
      id: principalEmail,
    };
  }

  if (resourceName !== undefined) {
    clientEvent.resource = {
      type: entry.resource?.type ?? 'gcp_resource',
      id: resourceName,
    };
  }

  if (callerIp !== undefined || userAgent !== undefined) {
    clientEvent.request = {
      ...(callerIp !== undefined ? { sourceIp: callerIp } : {}),
      ...(userAgent !== undefined ? { userAgent } : {}),
    };
  }

  return clientEvent;
}
