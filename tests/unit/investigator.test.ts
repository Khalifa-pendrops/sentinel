import { describe, expect, it } from 'vitest';
import {
  analyzeImpact,
  buildAttackGraph,
  buildEvidenceBundle,
  generateAttackStory,
  investigateIncident,
  validateInvestigationResponse,
  type AttackGraph,
  type AttackStory,
  type ImpactAssessment,
  type InvestigatorProvider,
} from '../../packages/attack-graph/src/index.js';
import type { CorrelatedIncident } from '../../packages/correlation-engine/src/index.js';
import type { SentinelEvent } from '../../packages/event-schema/src/index.js';
import { makeEvent } from '../fixtures/make-event.js';

interface CrossDomainFixture {
  incident: CorrelatedIncident;
  events: SentinelEvent[];
  graph: AttackGraph;
  story: AttackStory;
  impact: ImpactAssessment;
}

function makeCrossDomainFixture(): CrossDomainFixture {
  const appEvent = makeEvent({
    id: 'evt_app_key',
    source: { type: 'application', integrationId: 'express-demo' },
    action: { type: 'api_key.create', category: 'api_key', target: '/api/v1/keys' },
    actor: { type: 'user', id: 'compromised@sentinel.internal' },
    timestamp: '2026-12-21T14:55:00.000Z',
  });
  const gcpEvent = makeEvent({
    id: 'evt_gcp_iam',
    source: { type: 'gcp', integrationId: 'testbox-3cc16' },
    action: { type: 'google.iam.v1.IAM.SetIamPolicy', category: 'iam' },
    actor: { type: 'service_account', id: 'sentinel-connector@testbox-3cc16.iam.gserviceaccount.com' },
    resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
    timestamp: '2026-12-21T14:56:00.000Z',
  });
  const incident: CorrelatedIncident = {
    id: 'inc_inv_1',
    detections: [
      {
        id: 'det_app',
        ruleId: 'unexpected-api-key-created',
        evidenceLevel: 'confirmed',
        description: 'API key creation event observed',
        sourceEventIds: ['evt_app_key'],
      },
      {
        id: 'det_gcp',
        ruleId: 'unexpected-iam-change',
        evidenceLevel: 'confirmed',
        description: 'IAM policy change on resource projects/testbox-3cc16',
        sourceEventIds: ['evt_gcp_iam'],
      },
    ],
    links: [
      {
        id: 'link_cross',
        type: 'cross_domain',
        detectionIds: ['det_app', 'det_gcp'],
        evidence: 'cross-domain progression from application to cloud',
      },
    ],
  };

  const events = [appEvent, gcpEvent];
  const graph = buildAttackGraph(incident, events);
  const story = generateAttackStory(graph, incident, events);
  const impact = analyzeImpact(incident, events);
  return { incident, events, graph, story, impact };
}

describe('investigator', () => {
  it('builds a complete evidence bundle with allowed citations', () => {
    const { incident, events, graph, story, impact } = makeCrossDomainFixture();
    const bundle = buildEvidenceBundle(incident, events, graph, story, impact);

    expect(bundle.allowedCitations).toContain('det_app');
    expect(bundle.allowedCitations).toContain('det_gcp');
    expect(bundle.allowedCitations).toContain('evt_app_key');
    expect(bundle.allowedCitations).toContain('evt_gcp_iam');
    expect(bundle.allowedCitations).toContain('link_cross');
    expect(bundle.facts.some((fact) => fact.kind === 'capability')).toBe(true);
    expect(bundle.crossDomainContainmentBroken).toBe(true);
  });

  it('answers timeline, actor, blast radius, link, and remediation questions deterministically', async () => {
    const base = makeCrossDomainFixture();

    const timelineRes = await investigateIncident({ ...base, question: 'What happened step by step?' });
    expect(timelineRes.mode).toBe('deterministic');
    expect(timelineRes.confidence).toBe('confirmed');
    expect(timelineRes.claims.every((c) => c.tier === 'evidence')).toBe(true);
    expect(timelineRes.claims.flatMap((c) => c.citations)).toContain('evt_app_key');

    const actorRes = await investigateIncident({ ...base, question: 'Which actors are involved?' });
    expect(actorRes.answer).toContain('compromised@sentinel.internal');
    expect(actorRes.answer).toContain('sentinel-connector@testbox-3cc16.iam.gserviceaccount.com');

    const impactRes = await investigateIncident({ ...base, question: 'What is the blast radius?' });
    expect(impactRes.answer).toContain('CRITICAL');
    expect(impactRes.answer).toContain('90/100');

    const linkRes = await investigateIncident({ ...base, question: 'How are the events linked across domains?' });
    expect(linkRes.confidence).toBe('confirmed');
    expect(linkRes.answer).toContain('cross-domain');

    const remRes = await investigateIncident({ ...base, question: 'What should we remediate first?' });
    expect(remRes.claims.length).toBeGreaterThan(0);
    expect(remRes.answer.toLowerCase()).toContain('isolate');
  });

  it('returns unknown confidence rather than speculating about data exfiltration', async () => {
    const base = makeCrossDomainFixture();
    const res = await investigateIncident({ ...base, question: 'Was data exfiltrated?' });

    expect(res.mode).toBe('deterministic');
    expect(res.confidence).toBe('unknown');
    expect(res.answer).toContain('Unknown');
    expect(res.answer).toContain('cannot confirm');
  });

  it('strips hallucinated citations when validating LLM responses', () => {
    const { incident, events, graph, story, impact } = makeCrossDomainFixture();
    const bundle = buildEvidenceBundle(incident, events, graph, story, impact);

    const validated = validateInvestigationResponse(
      {
        answer: 'Confirmed IAM change.',
        confidence: 'confirmed',
        claims: [
          {
            statement: 'IAM policy was modified.',
            tier: 'evidence',
            evidenceLevel: 'confirmed',
            citations: ['evt_gcp_iam', 'evt_fabricated_999'],
          },
          {
            statement: 'Fabricated claim without valid citation.',
            tier: 'evidence',
            evidenceLevel: 'confirmed',
            citations: ['det_does_not_exist'],
          },
        ],
      },
      bundle,
      'Was IAM changed?',
      'llm',
    );

    expect(validated).not.toBeNull();
    expect(validated?.mode).toBe('llm');
    expect(validated?.claims[0]?.citations).toEqual(['evt_gcp_iam']);
    expect(validated?.claims[1]?.citations).toEqual([]);
    expect(validated?.claims[1]?.evidenceLevel).toBe('unknown');
  });

  it('falls back cleanly to deterministic mode when an external provider fails', async () => {
    const base = makeCrossDomainFixture();
    const failingProvider: InvestigatorProvider = {
      name: 'mock-failing-llm',
      answer: async () => {
        throw new Error('rate limit exceeded');
      },
    };

    const res = await investigateIncident({ ...base, question: 'What is the blast radius?' }, failingProvider);
    expect(res.mode).toBe('deterministic');
    expect(res.answer).toContain('90/100');
    expect(res.providerNote).toContain('mock-failing-llm');
    expect(res.providerNote).toContain('rate limit exceeded');
  });
});
