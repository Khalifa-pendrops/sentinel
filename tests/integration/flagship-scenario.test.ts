import { describe, expect, it } from 'vitest';
import { normalizeGcpAuditLog } from '../../connectors/gcp/src/normalize.js';
import type { GcpAuditLogEntry } from '../../connectors/gcp/src/types.js';
import { runPipeline } from '../../apps/workers/src/pipeline.js';
import type { RecentDetectionsProvider } from '../../apps/workers/src/history.js';
import type { Detection, EventHistory, BaselineHistory } from '../../packages/detection-engine/src/index.js';
import type { SentinelEvent } from '../../packages/event-schema/src/index.js';

const mockEventHistory: EventHistory = {
  countRecent: async () => 0,
};

const mockBaselineHistory: BaselineHistory = {
  countBaseline: async () => 0,
};

describe('Flagship Scenario: End-to-End Cross-Domain Attack Reconstruction', () => {
  it('reconstructs full attack from application compromise to GCP IAM privilege escalation', async () => {
    const organizationId = 'org_flagship_demo';
    const baseTime = Date.now();

    // In-memory sliding window history store to simulate stateful database between batches
    const storedDetections: Detection[] = [];
    const storedEvents: SentinelEvent[] = [];

    const mockDbRecentProvider: RecentDetectionsProvider = {
      getRecent: async (orgId: string) => {
        expect(orgId).toBe(organizationId);
        return {
          detections: [...storedDetections],
          events: [...storedEvents],
        };
      },
    };

    // =========================================================================
    // STAGE 1: Application Layer Compromise (SDK Telemetry)
    // =========================================================================
    // Attacker sends unauthorized probe to sensitive endpoint and generates a rogue API key
    const appReconEvent: SentinelEvent = {
      id: 'evt_app_recon',
      organizationId,
      timestamp: new Date(baseTime).toISOString(),
      ingestionTimestamp: new Date(baseTime + 100).toISOString(),
      source: { type: 'application', integrationId: 'ecommerce-frontend' },
      action: { type: 'http.request', category: 'http', target: '/admin/credentials' },
      actor: { type: 'user', id: 'adversary-ip-198.51.100.42' },
      outcome: { status: 'success' },
      confidence: 1,
      payload: { route: '/admin/credentials', method: 'GET' },
    };

    const appKeyCreationEvent: SentinelEvent = {
      id: 'evt_app_keygen',
      organizationId,
      timestamp: new Date(baseTime + 30000).toISOString(), // +30s
      ingestionTimestamp: new Date(baseTime + 30100).toISOString(),
      source: { type: 'application', integrationId: 'ecommerce-frontend' },
      action: { type: 'api_key.create', category: 'api_key', target: '/api/v1/keys' },
      actor: { type: 'user', id: 'adversary-ip-198.51.100.42' },
      outcome: { status: 'success' },
      confidence: 1,
      payload: { keyLabel: 'temp-service-token' },
    };

    // Run Stage 1 through pipeline (simulating worker processing application batch)
    const stage1Result = await runPipeline([appReconEvent, appKeyCreationEvent], {
      saveResults: false,
      eventHistory: mockEventHistory,
      baselineHistory: mockBaselineHistory,
      recentProvider: mockDbRecentProvider,
    });

    // Verify Stage 1 detections: sensitive endpoint access and unexpected API key created
    expect(stage1Result.incidents).toHaveLength(1);
    const stage1Incident = stage1Result.incidents[0]!;
    expect(stage1Incident.detections.map((d) => d.ruleId).sort()).toEqual([
      'sensitive-endpoint-access',
      'unexpected-api-key-created',
    ]);

    // Persist Stage 1 detections and events to our simulated DB history store
    storedDetections.push(...stage1Incident.detections);
    storedEvents.push(appReconEvent, appKeyCreationEvent);

    // =========================================================================
    // STAGE 2: Cloud Telemetry Ingestion (GCP Connector Normalization)
    // =========================================================================
    // Attacker uses stolen credentials 90 seconds later to escalate IAM permissions on testbox-3cc16
    const rawGcpAuditLog: GcpAuditLogEntry = {
      insertId: 'log_gcp_iam_001',
      timestamp: new Date(baseTime + 90000).toISOString(), // +90s (within 5-min window)
      resource: {
        type: 'gcp_project',
        labels: {
          project_id: 'testbox-3cc16',
        },
      },
      protoPayload: {
        serviceName: 'cloudresourcemanager.googleapis.com',
        methodName: 'google.iam.v1.IAM.SetIamPolicy',
        resourceName: '//cloudresourcemanager.googleapis.com/projects/testbox-3cc16',
        authenticationInfo: {
          principalEmail: 'sentinel-connector@testbox-3cc16.iam.gserviceaccount.com',
        },
        requestMetadata: {
          callerIp: '198.51.100.42', // Same IP as application adversary
          callerSuppliedUserAgent: 'google-cloud-sdk/480.0.0',
        },
        status: {
          code: 0, // Success
        },
      },
    };

    // Normalize GCP Audit Log through connectors/gcp
    const normalizedGcpEvent = normalizeGcpAuditLog(rawGcpAuditLog, 'testbox-3cc16');
    expect(normalizedGcpEvent.source.type).toBe('gcp');
    expect(normalizedGcpEvent.action.category).toBe('iam');

    // Ingestion pipeline stamps tenant organizationId
    const gcpSentinelEvent: SentinelEvent = {
      ...normalizedGcpEvent,
      organizationId,
      ingestionTimestamp: new Date(baseTime + 90200).toISOString(),
    };

    // =========================================================================
    // STAGE 3: Cross-Domain Pipeline Execution & Reconstruction
    // =========================================================================
    // Run Stage 2 GCP batch through pipeline with stateful recentProvider
    const stage2Result = await runPipeline([gcpSentinelEvent], {
      saveResults: false,
      eventHistory: mockEventHistory,
      baselineHistory: mockBaselineHistory,
      recentProvider: mockDbRecentProvider,
    });

    // 1. Verify Incident Creation & Clustering
    expect(stage2Result.incidents).toHaveLength(1);
    const finalIncident = stage2Result.incidents[0]!;
    expect(finalIncident.detections.length).toBeGreaterThanOrEqual(2);

    const detectedRuleIds = finalIncident.detections.map((d) => d.ruleId);
    expect(detectedRuleIds).toContain('unexpected-iam-change');
    expect(detectedRuleIds).toContain('unexpected-api-key-created');

    // 2. Verify Cross-Domain Link
    const crossDomainLink = finalIncident.links.find((l) => l.type === 'cross_domain');
    expect(crossDomainLink).toBeDefined();
    expect(crossDomainLink?.evidence).toContain('application');
    expect(crossDomainLink?.evidence).toContain('gcp');

    // 3. Verify Attack Graph
    expect(stage2Result.graphs).toHaveLength(1);
    const graph = stage2Result.graphs[0]!;
    expect(graph.incidentId).toBe(finalIncident.id);

    // Graph must contain nodes for application actor and cloud service account
    const actorNodes = graph.nodes.filter((n) => n.type === 'actor');
    expect(actorNodes.length).toBeGreaterThanOrEqual(1);

    // Graph must contain edges connecting the cross-domain detections
    expect(graph.edges.length).toBeGreaterThanOrEqual(2);

    // 4. Verify Evidence-Backed Attack Story
    expect(stage2Result.stories).toHaveLength(1);
    const story = stage2Result.stories[0]!;
    expect(story.incidentId).toBe(finalIncident.id);
    expect(story.severity).toBe('critical');
    expect(story.evidenceSummary.confirmed).toBeGreaterThanOrEqual(2);

    // Timeline must reflect the progression from Application to Cloud
    expect(story.timeline.some((t) => t.domain === 'application')).toBe(true);
    expect(story.timeline.some((t) => t.domain === 'cloud')).toBe(true);

    // Story markdown must present executive summary, progression table, and actionable remediation
    expect(story.narrativeMarkdown).toContain('# Incident Report: Cross-Domain Compromise');
    expect(story.narrativeMarkdown).toContain('### Executive Summary');
    expect(story.narrativeMarkdown).toContain('### Chronological Attack Progression');
    expect(story.narrativeMarkdown).toContain('### Immediate Remediation Actions');
    expect(story.recommendedRemediation.some((r) => r.toLowerCase().includes('revoke'))).toBe(true);
    expect(story.recommendedRemediation.some((r) => r.toLowerCase().includes('iam'))).toBe(true);

    // 5. Verify Blast Radius / Impact Assessment
    expect(stage2Result.impacts).toHaveLength(1);
    const impact = stage2Result.impacts[0]!;
    expect(impact.incidentId).toBe(finalIncident.id);
    expect(impact.impactLevel).toBe('critical');
    expect(impact.blastRadiusScore).toBe(100);
    expect(impact.crossDomainContainmentBroken).toBe(true);
    expect(impact.affectedDomains).toEqual(['application', 'cloud']);
    expect(impact.visibilityGaps).toHaveLength(0);
  });
});
