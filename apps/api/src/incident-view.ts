import {
  analyzeImpact,
  buildAttackGraph,
  createGeminiInvestigatorProvider,
  generateAttackStory,
  investigateIncident,
  resolveIncidentEndedAt,
  verifyRemediation,
  type AttackGraph,
  type AttackStory,
  type ImpactAssessment,
  type ImpactDomain,
  type ImpactLevel,
  type InvestigationResponse,
  type InvestigatorProvider,
  type RemediationVerificationReport,
  type VerifyRemediationOptions,
} from '@sentinel/attack-graph';
import { correlateDetections, type CorrelatedIncident, type CorrelationLink } from '@sentinel/correlation-engine';
import type { IncidentWithDetails } from '@sentinel/db';
import type { SentinelEvent } from '@sentinel/event-schema';

export interface IncidentSummary {
  id: string;
  organizationId: string;
  createdAt: string;
  title: string;
  severity: AttackStory['severity'];
  impactLevel: ImpactLevel;
  blastRadiusScore: number;
  crossDomainContainmentBroken: boolean;
  affectedDomains: ImpactDomain[];
  confidence: number;
  detectionCount: number;
  eventCount: number;
  hasCrossDomain: boolean;
  actors: string[];
  resources: string[];
  evidenceSummary: AttackStory['evidenceSummary'];
}

export interface IncidentDetail {
  id: string;
  organizationId: string;
  createdAt: string;
  detections: IncidentWithDetails['detections'];
  links: CorrelationLink[];
  attackGraph: AttackGraph;
  attackStory: AttackStory;
  impact: ImpactAssessment;
}

function reconstructCorrelatedIncident(record: IncidentWithDetails): {
  correlated: CorrelatedIncident;
  graph: AttackGraph;
  story: AttackStory;
  impact: ImpactAssessment;
} {
  const correlatedResults = correlateDetections(record.detections, record.events);
  const links = correlatedResults.flatMap((item) => item.links);

  const correlated: CorrelatedIncident = {
    id: record.id,
    detections: record.detections,
    links,
  };

  const graph = buildAttackGraph(correlated, record.events);
  const story = generateAttackStory(graph, correlated, record.events);
  const impact = analyzeImpact(correlated, record.events);
  return { correlated, graph, story, impact };
}

export function buildIncidentSummary(record: IncidentWithDetails): IncidentSummary {
  const { correlated, story, impact } = reconstructCorrelatedIncident(record);

  return {
    id: record.id,
    organizationId: record.organizationId,
    createdAt: record.createdAt.toISOString(),
    title: story.title,
    severity: story.severity,
    impactLevel: impact.impactLevel,
    blastRadiusScore: impact.blastRadiusScore,
    crossDomainContainmentBroken: impact.crossDomainContainmentBroken,
    affectedDomains: impact.affectedDomains,
    confidence: story.confidence,
    detectionCount: record.detections.length,
    eventCount: record.events.length,
    hasCrossDomain: correlated.links.some((link) => link.type === 'cross_domain'),
    actors: story.actors,
    resources: story.resources,
    evidenceSummary: story.evidenceSummary,
  };
}

export function buildIncidentDetail(record: IncidentWithDetails): IncidentDetail {
  const { correlated, graph, story, impact } = reconstructCorrelatedIncident(record);

  return {
    id: record.id,
    organizationId: record.organizationId,
    createdAt: record.createdAt.toISOString(),
    detections: correlated.detections,
    links: correlated.links,
    attackGraph: graph,
    attackStory: story,
    impact,
  };
}

function resolveConfiguredProvider(): InvestigatorProvider | undefined {
  const apiKey = process.env['GEMINI_API_KEY'] ?? process.env['SENTINEL_INVESTIGATOR_API_KEY'];
  if (apiKey === undefined || apiKey.trim().length === 0) {
    return undefined;
  }
  const model = process.env['SENTINEL_INVESTIGATOR_MODEL'];
  return createGeminiInvestigatorProvider({
    apiKey: apiKey.trim(),
    ...(model !== undefined && model.trim().length > 0 ? { model: model.trim() } : {}),
  });
}

export async function investigateIncidentRecord(
  record: IncidentWithDetails,
  question: string,
  provider?: InvestigatorProvider,
): Promise<InvestigationResponse> {
  const { correlated, graph, story, impact } = reconstructCorrelatedIncident(record);
  return investigateIncident(
    {
      incident: correlated,
      events: record.events,
      graph,
      story,
      impact,
      question,
    },
    provider ?? resolveConfiguredProvider(),
  );
}

export function getIncidentRemediationCutoff(record: IncidentWithDetails): Date {
  return resolveIncidentEndedAt(record.events, record.createdAt);
}

export function buildRemediationReport(
  record: IncidentWithDetails,
  postIncidentEvents: SentinelEvent[],
  options?: VerifyRemediationOptions,
): RemediationVerificationReport {
  const { correlated } = reconstructCorrelatedIncident(record);
  return verifyRemediation(correlated, record.events, postIncidentEvents, {
    incidentFallbackTime: record.createdAt,
    ...options,
  });
}
