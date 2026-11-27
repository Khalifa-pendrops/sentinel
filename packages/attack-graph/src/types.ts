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
