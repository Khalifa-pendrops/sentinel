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

export type InvestigationMode = 'deterministic' | 'llm';
export type InvestigationConfidence = 'confirmed' | 'suspected' | 'unknown';
export type InvestigationClaimTier = 'evidence' | 'derived_fact' | 'inference';

export interface EvidenceFact {
  id: string;
  kind: 'detection' | 'link' | 'capability' | 'asset';
  evidenceLevel: EvidenceLevel;
  statement: string;
  sourceIds: string[];
}

export interface EvidenceBundle {
  incidentId: string;
  title: string;
  severity: AttackStory['severity'];
  impactLevel: ImpactLevel;
  blastRadiusScore: number;
  crossDomainContainmentBroken: boolean;
  actors: string[];
  resources: string[];
  timeline: AttackTimelineEntry[];
  facts: EvidenceFact[];
  visibilityGaps: string[];
  recommendedPriorities: string[];
  allowedCitations: string[];
}

export interface InvestigationClaim {
  statement: string;
  tier: InvestigationClaimTier;
  evidenceLevel: EvidenceLevel;
  citations: string[];
}

export interface InvestigationResponse {
  incidentId: string;
  question: string;
  mode: InvestigationMode;
  confidence: InvestigationConfidence;
  answer: string;
  claims: InvestigationClaim[];
  visibilityGaps: string[];
  followUpQuestions: string[];
  providerNote?: string;
}

export interface InvestigatorProvider {
  name: string;
  answer(bundle: EvidenceBundle, question: string): Promise<InvestigationResponse>;
}

export type RemediationCheckStatus = 'verified' | 'regressed' | 'pending' | 'unknown';
export type RemediationCheckKind =
  | 'actor_containment'
  | 'iam_binding_stability'
  | 'api_key_activity'
  | 'sensitive_endpoint_access'
  | 'service_activation';

export interface RemediationCheck {
  id: string;
  kind: RemediationCheckKind;
  title: string;
  domain: ImpactDomain;
  status: RemediationCheckStatus;
  rationale: string;
  evidenceEventIds: string[];
  observedDomainEvents: number;
  matchingRecurrenceCount: number;
}

export interface RemediationVerificationReport {
  incidentId: string;
  overallStatus: RemediationCheckStatus;
  checkedAt: string;
  incidentEndedAt: string;
  observationWindowMs: number;
  postIncidentEventCount: number;
  checks: RemediationCheck[];
  summary: string;
}
