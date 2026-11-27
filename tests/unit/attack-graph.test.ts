import { describe, expect, it } from 'vitest';
import type { Detection } from '../../packages/detection-engine/src/types.js';
import type { CorrelatedIncident } from '../../packages/correlation-engine/src/types.js';
import { buildAttackGraph } from '../../packages/attack-graph/src/build-graph.js';
import { makeEvent } from '../fixtures/make-event.js';

describe('attack-graph', () => {
  it('constructs detection, actor, and resource nodes with appropriate edges', () => {
    const event = makeEvent({
      id: 'evt_1',
      actor: { type: 'service_account', id: 'sa@testbox-3cc16.iam.gserviceaccount.com' },
      resource: { type: 'gcp_project', id: 'projects/testbox-3cc16' },
    });

    const det: Detection = {
      id: 'det_1',
      ruleId: 'unexpected-iam-change',
      evidenceLevel: 'confirmed',
      description: 'IAM change on testbox-3cc16',
      sourceEventIds: ['evt_1'],
    };

    const incident: CorrelatedIncident = {
      id: 'inc_1',
      detections: [det],
      links: [],
    };

    const graph = buildAttackGraph(incident, [event]);
    expect(graph.incidentId).toBe('inc_1');

    const nodeTypes = graph.nodes.map((n) => n.type).sort();
    expect(nodeTypes).toEqual(['actor', 'detection', 'resource']);

    expect(graph.edges).toHaveLength(2);
    expect(graph.edges.some((e) => e.target.includes('sa@testbox-3cc16'))).toBe(true);
    expect(graph.edges.some((e) => e.target.includes('projects/testbox-3cc16'))).toBe(true);
  });

  it('links detections together using incident correlation links', () => {
    const event1 = makeEvent({ id: 'evt_1' });
    const event2 = makeEvent({ id: 'evt_2' });

    const det1: Detection = {
      id: 'det_1',
      ruleId: 'unexpected-api-key-created',
      evidenceLevel: 'confirmed',
      description: 'API key created',
      sourceEventIds: ['evt_1'],
    };
    const det2: Detection = {
      id: 'det_2',
      ruleId: 'unexpected-iam-change',
      evidenceLevel: 'confirmed',
      description: 'IAM policy changed',
      sourceEventIds: ['evt_2'],
    };

    const incident: CorrelatedIncident = {
      id: 'inc_1',
      detections: [det1, det2],
      links: [
        {
          id: 'link_1',
          type: 'cross_domain',
          detectionIds: ['det_1', 'det_2'],
          evidence: 'cross-domain correlation',
        },
      ],
    };

    const graph = buildAttackGraph(incident, [event1, event2]);
    const correlationEdge = graph.edges.find((e) => e.source === 'det_1' && e.target === 'det_2');
    expect(correlationEdge).toBeDefined();
    expect(correlationEdge?.evidence).toBe('cross-domain correlation');
  });
});
