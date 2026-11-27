import type { ClientEvent } from '@sentinel/event-schema';
import type { GcpAuditLogEntry, GcpConnectorConfig } from './types.js';
import { normalizeGcpAuditLog } from './normalize.js';

export interface AuditLogPollOptions {
  since?: Date | undefined;
  services?: string[] | undefined;
  maxEntries?: number | undefined;
}

export function buildAuditLogFilter(options: AuditLogPollOptions = {}): string {
  const parts: string[] = ['logName:"cloudaudit.googleapis.com"'];

  if (options.since !== undefined) {
    parts.push('timestamp >= "' + options.since.toISOString() + '"');
  }

  if (options.services !== undefined && options.services.length > 0) {
    const serviceFilter = options.services.map((s) => 'protoPayload.serviceName="' + s + '"').join(' OR ');
    parts.push('(' + serviceFilter + ')');
  }

  return parts.join(' AND ');
}

export function parseAuditLogs(entries: GcpAuditLogEntry[], projectId: string): ClientEvent[] {
  return entries.map((entry) => normalizeGcpAuditLog(entry, projectId));
}

export function pollAuditLogs(
  config: GcpConnectorConfig,
  entries: GcpAuditLogEntry[] = [],
): ClientEvent[] {
  return parseAuditLogs(entries, config.projectId);
}
