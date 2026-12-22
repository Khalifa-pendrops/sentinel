import type { EvidenceLevel } from '@sentinel/event-schema';

export type GraphNodeType = 'detection' | 'actor' | 'resource';

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  label: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  evidence: string;
}

export interface AttackGraph {
  incidentId: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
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

export interface AttackStory {
  incidentId: string;
  title: string;
  summary: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;
  timeline: AttackTimelineEntry[];
  actors: string[];
  resources: string[];
  evidenceSummary: {
    confirmed: number;
    suspected: number;
    not_detected: number;
    unknown: number;
  };
  narrativeMarkdown: string;
  recommendedRemediation: string[];
}

export type ImpactLevel = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export type ImpactDomain = 'application' | 'cloud' | 'identity';
export type ImpactCategory =
  | 'privilege_escalation'
  | 'credential_exposure'
  | 'service_expansion'
  | 'sensitive_data_access'
  | 'authentication_pressure'
  | 'authorization_bypass_attempt'
  | 'anomalous_surface_access';

export interface ExposedCapability {
  category: ImpactCategory;
  label: string;
  domain: ImpactDomain;
  evidenceLevel: EvidenceLevel;
  supportingDetectionIds: string[];
  rationale: string;
}

export type AffectedAssetKind =
  | 'actor'
  | 'service_account'
  | 'cloud_project'
  | 'cloud_service'
  | 'endpoint'
  | 'resource';

export interface AffectedAsset {
  id: string;
  kind: AffectedAssetKind;
  domain: ImpactDomain | 'unknown';
  exposure: EvidenceLevel;
}

export interface ImpactAssessment {
  incidentId: string;
  impactLevel: ImpactLevel;
  blastRadiusScore: number;
  affectedDomains: ImpactDomain[];
  crossDomainContainmentBroken: boolean;
  exposedCapabilities: ExposedCapability[];
  affectedAssets: AffectedAsset[];
  visibilityGaps: string[];
  summary: string;
  recommendedPriorities: string[];
}
