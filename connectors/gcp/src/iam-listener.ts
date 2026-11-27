import type { ClientEvent } from '@sentinel/event-schema';
import type { GcpAuditLogEntry, GcpConnectorConfig } from './types.js';
import { normalizeGcpAuditLog } from './normalize.js';

export function isIamAuditLog(entry: GcpAuditLogEntry): boolean {
  const service = (entry.protoPayload?.serviceName ?? '').toLowerCase();
  const method = (entry.protoPayload?.methodName ?? '').toLowerCase();
  return service.includes('iam') || method.includes('iam') || method.includes('setiampolicy');
}

export function filterIamAuditLogs(entries: GcpAuditLogEntry[]): GcpAuditLogEntry[] {
  return entries.filter(isIamAuditLog);
}

export function pollIamChanges(
  config: GcpConnectorConfig,
  entries: GcpAuditLogEntry[] = [],
): ClientEvent[] {
  const iamEntries = filterIamAuditLogs(entries);
  return iamEntries.map((entry) => normalizeGcpAuditLog(entry, config.projectId));
}
