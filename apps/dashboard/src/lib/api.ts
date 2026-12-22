import { buildUpstreamAuthHeaders } from './session';

export interface SentinelEventRow {
  id: string;
  organizationId: string;
  sourceType: string;
  actionType: string;
  outcomeStatus: string;
  confidence: number;
  timestamp: string;
}

export interface EventsResponse {
  events: SentinelEventRow[];
  nextCursor: string | null;
}

export type EvidenceLevel = 'confirmed' | 'suspected' | 'not_detected' | 'unknown';
export type IncidentSeverity = 'critical' | 'high' | 'medium' | 'low';
export type ImpactLevel = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export type ImpactDomain = 'application' | 'cloud' | 'identity';

export interface ExposedCapabilityRecord {
  category: string;
  label: string;
  domain: ImpactDomain;
  evidenceLevel: EvidenceLevel;
  supportingDetectionIds: string[];
  rationale: string;
}

export interface AffectedAssetRecord {
  id: string;
  kind: 'actor' | 'service_account' | 'cloud_project' | 'cloud_service' | 'endpoint' | 'resource';
  domain: ImpactDomain | 'unknown';
  exposure: EvidenceLevel;
}

export interface ImpactAssessmentRecord {
  incidentId: string;
  impactLevel: ImpactLevel;
  blastRadiusScore: number;
  affectedDomains: ImpactDomain[];
  crossDomainContainmentBroken: boolean;
  exposedCapabilities: ExposedCapabilityRecord[];
  affectedAssets: AffectedAssetRecord[];
  visibilityGaps: string[];
  summary: string;
  recommendedPriorities: string[];
}

export interface EvidenceSummary {
  confirmed: number;
  suspected: number;
  not_detected: number;
  unknown: number;
}

export interface IncidentSummary {
  id: string;
  organizationId: string;
  createdAt: string;
  title: string;
  severity: IncidentSeverity;
  impactLevel?: ImpactLevel;
  blastRadiusScore?: number;
  crossDomainContainmentBroken?: boolean;
  affectedDomains?: ImpactDomain[];
  confidence: number;
  detectionCount: number;
  eventCount: number;
  hasCrossDomain: boolean;
  actors: string[];
  resources: string[];
  evidenceSummary: EvidenceSummary;
}

export interface IncidentsResponse {
  incidents: IncidentSummary[];
  nextCursor: string | null;
}

export interface DetectionRecord {
  id: string;
  ruleId: string;
  evidenceLevel: EvidenceLevel;
  description: string;
  sourceEventIds: string[];
}

export interface CorrelationLinkRecord {
  id: string;
  type: 'shared_trace' | 'shared_actor' | 'shared_resource' | 'time_window' | 'cross_domain';
  detectionIds: string[];
  evidence: string;
}

export interface GraphNodeRecord {
  id: string;
  type: 'detection' | 'actor' | 'resource';
  label: string;
}

export interface GraphEdgeRecord {
  id: string;
  source: string;
  target: string;
  evidence: string;
}

export interface AttackTimelineEntry {
  timestamp: string;
  domain: 'application' | 'cloud' | 'identity' | 'unknown';
  action: string;
  actor: string;
  resource: string;
  evidenceLevel: EvidenceLevel;
  description: string;
  eventId: string;
}

export interface AttackStoryRecord {
  incidentId: string;
  title: string;
  summary: string;
  severity: IncidentSeverity;
  confidence: number;
  timeline: AttackTimelineEntry[];
  actors: string[];
  resources: string[];
  evidenceSummary: EvidenceSummary;
  narrativeMarkdown: string;
  recommendedRemediation: string[];
}

export interface IncidentDetailResponse {
  id: string;
  organizationId: string;
  createdAt: string;
  detections: DetectionRecord[];
  links: CorrelationLinkRecord[];
  attackGraph: {
    incidentId: string;
    nodes: GraphNodeRecord[];
    edges: GraphEdgeRecord[];
  };
  attackStory: AttackStoryRecord;
  impact?: ImpactAssessmentRecord;
}

async function fetchJson<T>(path: string): Promise<T | null> {
  const apiUrl = process.env['SENTINEL_API_URL'] ?? 'http://localhost:8081';
  const headers = await buildUpstreamAuthHeaders(false);

  if (headers === null) {
    return null;
  }

  try {
    const response = await fetch(apiUrl + path, {
      headers,
      cache: 'no-store',
    });

    if (!response.ok) {
      return null;
    }

    return (await response.json()) as T;
  } catch {
    return null;
  }
}

export async function fetchEvents(): Promise<EventsResponse | null> {
  return fetchJson<EventsResponse>('/v1/events');
}

export async function fetchIncidents(): Promise<IncidentsResponse | null> {
  return fetchJson<IncidentsResponse>('/v1/incidents');
}

export type RemediationCheckStatus = 'verified' | 'regressed' | 'pending' | 'unknown';

export interface RemediationCheckRecord {
  id: string;
  kind: string;
  title: string;
  domain: ImpactDomain;
  status: RemediationCheckStatus;
  rationale: string;
  evidenceEventIds: string[];
  observedDomainEvents: number;
  matchingRecurrenceCount: number;
}

export interface RemediationVerificationResponse {
  incidentId: string;
  overallStatus: RemediationCheckStatus;
  checkedAt: string;
  incidentEndedAt: string;
  observationWindowMs: number;
  postIncidentEventCount: number;
  checks: RemediationCheckRecord[];
  summary: string;
}

export async function fetchIncidentDetail(id: string): Promise<IncidentDetailResponse | null> {
  return fetchJson<IncidentDetailResponse>('/v1/incidents/' + encodeURIComponent(id));
}

export interface TelemetrySourceReport {
  sourceType: string;
  integrationId: string;
  lastIngestedAt: string | null;
  eventCount: number;
  ageMs: number | null;
  status: 'healthy' | 'stale';
}

export interface TelemetryGapResponse {
  checkedAt: string;
  staleThresholdMs: number;
  overallStatus: 'healthy' | 'degraded' | 'blind';
  sources: TelemetrySourceReport[];
  staleSources: TelemetrySourceReport[];
  missingDomains: Array<'application' | 'cloud'>;
  summary: string;
}

export async function fetchIncidentRemediation(id: string): Promise<RemediationVerificationResponse | null> {
  return fetchJson<RemediationVerificationResponse>('/v1/incidents/' + encodeURIComponent(id) + '/remediation');
}

export async function fetchTelemetryGaps(): Promise<TelemetryGapResponse | null> {
  return fetchJson<TelemetryGapResponse>('/v1/telemetry/gaps');
}
