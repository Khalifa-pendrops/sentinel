export interface GcpConnectorConfig {
  projectId: string;
  ingestionUrl?: string;
  apiKey?: string;
}

export interface GcpAuditLogAuthenticationInfo {
  principalEmail?: string;
  authoritySelector?: string;
  serviceAccountKeyName?: string;
}

export interface GcpAuditLogRequestMetadata {
  callerIp?: string;
  callerSuppliedUserAgent?: string;
}

export interface GcpAuditLogStatus {
  code?: number;
  message?: string;
}

export interface GcpAuditLogProtoPayload {
  '@type'?: string;
  serviceName?: string;
  methodName?: string;
  resourceName?: string;
  authenticationInfo?: GcpAuditLogAuthenticationInfo;
  requestMetadata?: GcpAuditLogRequestMetadata;
  status?: GcpAuditLogStatus;
  serviceData?: Record<string, unknown>;
  request?: Record<string, unknown>;
  response?: Record<string, unknown>;
}

export interface GcpAuditLogEntry {
  insertId?: string;
  timestamp?: string;
  protoPayload?: GcpAuditLogProtoPayload;
  resource?: {
    type?: string;
    labels?: Record<string, string>;
  };
}

