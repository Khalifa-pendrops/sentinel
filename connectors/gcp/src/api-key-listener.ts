import type { ClientEvent } from '@sentinel/event-schema';
import type { GcpAuditLogEntry, GcpConnectorConfig } from './types.js';
import { normalizeGcpAuditLog } from './normalize.js';

export function isApiKeyAuditLog(entry: GcpAuditLogEntry): boolean {
  const service = (entry.protoPayload?.serviceName ?? '').toLowerCase();
  const method = (entry.protoPayload?.methodName ?? '').toLowerCase();
  return service.includes('apikeys') || method.includes('apikey');
}

export function filterApiKeyAuditLogs(entries: GcpAuditLogEntry[]): GcpAuditLogEntry[] {
  return entries.filter(isApiKeyAuditLog);
}

export function pollApiKeyActivity(
  config: GcpConnectorConfig,
  entries: GcpAuditLogEntry[] = [],
): ClientEvent[] {
  const apiKeyEntries = filterApiKeyAuditLogs(entries);
  return apiKeyEntries.map((entry) => normalizeGcpAuditLog(entry, config.projectId));
}
