import type { EvidenceLevel, SentinelEvent } from '@sentinel/event-schema';
import type { CorrelatedIncident } from '@sentinel/correlation-engine';
import type {
  AttackGraph,
  AttackStory,
  EvidenceBundle,
  EvidenceFact,
  ImpactAssessment,
  InvestigationClaim,
  InvestigationClaimTier,
  InvestigationConfidence,
  InvestigationResponse,
  InvestigatorProvider,
} from './types.js';

const DEFAULT_FOLLOW_UPS = [
  'What happened step by step?',
  'Which actors and resources are involved?',
  'What is the blast radius and impact?',
  'How are the application and cloud events linked?',
  'What should we remediate first?',
];

export interface InvestigateIncidentInput {
  incident: CorrelatedIncident;
  events: SentinelEvent[];
  graph: AttackGraph;
  story: AttackStory;
  impact: ImpactAssessment;
  question: string;
}

export interface GeminiProviderOptions {
  apiKey: string;
  model?: string;
  timeoutMs?: number;
}

export function buildEvidenceBundle(
  incident: CorrelatedIncident,
  _events: SentinelEvent[],
  _graph: AttackGraph,
  story: AttackStory,
  impact: ImpactAssessment,
): EvidenceBundle {
  const facts: EvidenceFact[] = [];
  const allowedCitationsSet = new Set<string>();

  for (const detection of incident.detections) {
    allowedCitationsSet.add(detection.id);
    for (const eventId of detection.sourceEventIds) {
      allowedCitationsSet.add(eventId);
    }
    facts.push({
      id: detection.id,
      kind: 'detection',
      evidenceLevel: detection.evidenceLevel,
      statement: '[' + detection.ruleId + '] ' + detection.description,
      sourceIds: [detection.id, ...detection.sourceEventIds],
    });
  }

  for (const link of incident.links) {
    allowedCitationsSet.add(link.id);
    facts.push({
      id: link.id,
      kind: 'link',
      evidenceLevel: link.type === 'cross_domain' || link.type === 'shared_trace' ? 'confirmed' : 'suspected',
      statement: '[' + link.type + '] ' + link.evidence,
      sourceIds: [link.id, ...link.detectionIds],
    });
  }

  for (const capability of impact.exposedCapabilities) {
    facts.push({
      id: 'cap_' + capability.category + '_' + capability.domain,
      kind: 'capability',
      evidenceLevel: capability.evidenceLevel,
      statement: capability.label + ' (' + capability.domain + '): ' + capability.rationale,
      sourceIds: [...capability.supportingDetectionIds],
    });
  }

  for (const asset of impact.affectedAssets) {
    facts.push({
      id: 'asset_' + asset.kind + '_' + asset.id,
      kind: 'asset',
      evidenceLevel: asset.exposure,
      statement: asset.kind + ' ' + asset.id + ' (' + asset.domain + ')',
      sourceIds: [],
    });
  }

  return {
    incidentId: incident.id,
    title: story.title,
    severity: story.severity,
    impactLevel: impact.impactLevel,
    blastRadiusScore: impact.blastRadiusScore,
    crossDomainContainmentBroken: impact.crossDomainContainmentBroken,
    actors: story.actors,
    resources: story.resources,
    timeline: story.timeline,
    facts,
    visibilityGaps: impact.visibilityGaps,
    recommendedPriorities: impact.recommendedPriorities,
    allowedCitations: Array.from(allowedCitationsSet),
  };
}

function highestConfidenceFromLevels(levels: EvidenceLevel[]): InvestigationConfidence {
  if (levels.includes('confirmed')) {
    return 'confirmed';
  }
  if (levels.includes('suspected')) {
    return 'suspected';
  }
  return 'unknown';
}

function sanitizeCitations(citations: string[], allowedCitations: Set<string>): string[] {
  const unique: string[] = [];
  for (const id of citations) {
    if (allowedCitations.has(id) && !unique.includes(id)) {
      unique.push(id);
    }
  }
  return unique;
}

function isValidTier(value: unknown): value is InvestigationClaimTier {
  return value === 'evidence' || value === 'derived_fact' || value === 'inference';
}

function isValidEvidenceLevel(value: unknown): value is EvidenceLevel {
  return value === 'confirmed' || value === 'suspected' || value === 'not_detected' || value === 'unknown';
}

function isValidConfidence(value: unknown): value is InvestigationConfidence {
  return value === 'confirmed' || value === 'suspected' || value === 'unknown';
}

function buildFollowUps(question: string): string[] {
  const normalized = question.toLowerCase();
  return DEFAULT_FOLLOW_UPS.filter((candidate) => candidate.toLowerCase() !== normalized).slice(0, 3);
}

export function deterministicInvestigate(bundle: EvidenceBundle, question: string): InvestigationResponse {
  const q = question.trim().toLowerCase();
  const detectionFacts = bundle.facts.filter((fact) => fact.kind === 'detection');
  const linkFacts = bundle.facts.filter((fact) => fact.kind === 'link');
  const capabilityFacts = bundle.facts.filter((fact) => fact.kind === 'capability');

  // Unverified / gap / exfiltration / lateral movement questions: strictly conservative
  const asksUnobserved =
    q.includes('exfiltrat') ||
    q.includes('stolen data') ||
    q.includes('data leak') ||
    q.includes('gap') ||
    q.includes('missing') ||
    q.includes('blind spot') ||
    q.includes('unknown');

  if (asksUnobserved) {
    const gapText =
      bundle.visibilityGaps.length > 0
        ? ' Recorded visibility gaps: ' + bundle.visibilityGaps.join(' ')
        : ' No domain visibility gaps were flagged, but Sentinel has no DLP or egress-volume telemetry confirming data exfiltration.';

    return {
      incidentId: bundle.incidentId,
      question,
      mode: 'deterministic',
      confidence: 'unknown',
      answer:
        'Unknown — Sentinel cannot confirm that claim from the observed telemetry for incident ' +
        bundle.incidentId +
        '. Only recorded detections, correlation links, and blast-radius evidence are reported.' +
        gapText,
      claims: bundle.visibilityGaps.map((gap) => ({
        statement: gap,
        tier: 'derived_fact',
        evidenceLevel: 'unknown',
        citations: [],
      })),
      visibilityGaps: bundle.visibilityGaps,
      followUpQuestions: buildFollowUps(question),
    };
  }

  // Remediation / priority / next step
  if (q.includes('remediat') || q.includes('fix') || q.includes('mitigat') || q.includes('should we do')) {
    const priorities = bundle.recommendedPriorities;
    if (priorities.length === 0) {
      return {
        incidentId: bundle.incidentId,
        question,
        mode: 'deterministic',
        confidence: 'unknown',
        answer: 'No specific remediation priorities were derived because no exposed capabilities were matched.',
        claims: [],
        visibilityGaps: bundle.visibilityGaps,
        followUpQuestions: buildFollowUps(question),
      };
    }

    const claims: InvestigationClaim[] = priorities.map((step) => ({
      statement: step,
      tier: 'derived_fact',
      evidenceLevel: highestConfidenceFromLevels(detectionFacts.map((f) => f.evidenceLevel)) === 'confirmed'
        ? 'confirmed'
        : 'suspected',
      citations: detectionFacts.slice(0, 3).map((fact) => fact.id),
    }));

    return {
      incidentId: bundle.incidentId,
      question,
      mode: 'deterministic',
      confidence: highestConfidenceFromLevels(detectionFacts.map((fact) => fact.evidenceLevel)),
      answer:
        'Prioritized response plan for incident ' +
        bundle.incidentId +
        ' (' +
        bundle.impactLevel.toUpperCase() +
        ' impact): ' +
        priorities.map((step, idx) => String(idx + 1) + ') ' + step).join(' '),
      claims,
      visibilityGaps: bundle.visibilityGaps,
      followUpQuestions: buildFollowUps(question),
    };
  }

  // Impact / blast radius / risk / exposed
  if (q.includes('impact') || q.includes('blast') || q.includes('radius') || q.includes('risk') || q.includes('expos')) {
    if (capabilityFacts.length === 0 && bundle.blastRadiusScore === 0) {
      return {
        incidentId: bundle.incidentId,
        question,
        mode: 'deterministic',
        confidence: 'unknown',
        answer: 'Insufficient evidence to quantify blast radius for incident ' + bundle.incidentId + '.',
        claims: [],
        visibilityGaps: bundle.visibilityGaps,
        followUpQuestions: buildFollowUps(question),
      };
    }

    const claims: InvestigationClaim[] = capabilityFacts.map((fact) => ({
      statement: fact.statement,
      tier: 'derived_fact',
      evidenceLevel: fact.evidenceLevel,
      citations: fact.sourceIds,
    }));

    return {
      incidentId: bundle.incidentId,
      question,
      mode: 'deterministic',
      confidence: highestConfidenceFromLevels(capabilityFacts.map((fact) => fact.evidenceLevel)),
      answer:
        'Blast radius is assessed as ' +
        bundle.impactLevel.toUpperCase() +
        ' (' +
        bundle.blastRadiusScore +
        '/100) across ' +
        capabilityFacts.length +
        ' exposed capability area(s).' +
        (bundle.crossDomainContainmentBroken ? ' Cross-domain containment between application and cloud was broken.' : ''),
      claims,
      visibilityGaps: bundle.visibilityGaps,
      followUpQuestions: buildFollowUps(question),
    };
  }

  // Correlation / cross-domain / linked
  if (q.includes('link') || q.includes('correlat') || q.includes('cross-domain') || q.includes('cross domain') || q.includes('connect')) {
    if (linkFacts.length === 0) {
      return {
        incidentId: bundle.incidentId,
        question,
        mode: 'deterministic',
        confidence: 'unknown',
        answer:
          'No inter-detection correlation links were reconstructed for incident ' +
          bundle.incidentId +
          '. Cross-domain causality cannot be claimed without supporting links.',
        claims: [],
        visibilityGaps: bundle.visibilityGaps,
        followUpQuestions: buildFollowUps(question),
      };
    }

    const hasCrossDomain = bundle.crossDomainContainmentBroken;
    return {
      incidentId: bundle.incidentId,
      question,
      mode: 'deterministic',
      confidence: hasCrossDomain ? 'confirmed' : 'suspected',
      answer:
        'Found ' +
        linkFacts.length +
        ' correlation link(s) connecting detections in incident ' +
        bundle.incidentId +
        (hasCrossDomain
          ? ', including explicit cross-domain links from application telemetry to cloud infrastructure telemetry.'
          : '. No cross-domain link was confirmed in this incident.'),
      claims: linkFacts.map((fact) => ({
        statement: fact.statement,
        tier: 'derived_fact',
        evidenceLevel: fact.evidenceLevel,
        citations: fact.sourceIds,
      })),
      visibilityGaps: bundle.visibilityGaps,
      followUpQuestions: buildFollowUps(question),
    };
  }

  // Actors / resources / who / identity
  if (q.includes('who') || q.includes('actor') || q.includes('identit') || q.includes('service account') || q.includes('resource')) {
    if (bundle.actors.length === 0 && bundle.resources.length === 0) {
      return {
        incidentId: bundle.incidentId,
        question,
        mode: 'deterministic',
        confidence: 'unknown',
        answer: 'No actors or target resources were captured in the event envelopes for incident ' + bundle.incidentId + '.',
        claims: [],
        visibilityGaps: bundle.visibilityGaps,
        followUpQuestions: buildFollowUps(question),
      };
    }

    const actorCitations = bundle.timeline
      .filter((entry) => bundle.actors.includes(entry.actor))
      .map((entry) => entry.eventId);

    const claims: InvestigationClaim[] = [];
    if (bundle.actors.length > 0) {
      claims.push({
        statement: 'Observed actor(s): ' + bundle.actors.join(', '),
        tier: 'evidence',
        evidenceLevel: highestConfidenceFromLevels(bundle.timeline.map((entry) => entry.evidenceLevel)),
        citations: Array.from(new Set(actorCitations)),
      });
    }
    if (bundle.resources.length > 0) {
      claims.push({
        statement: 'Target resource(s): ' + bundle.resources.join(', '),
        tier: 'evidence',
        evidenceLevel: highestConfidenceFromLevels(bundle.timeline.map((entry) => entry.evidenceLevel)),
        citations: Array.from(new Set(bundle.timeline.map((entry) => entry.eventId))),
      });
    }

    return {
      incidentId: bundle.incidentId,
      question,
      mode: 'deterministic',
      confidence: highestConfidenceFromLevels(claims.map((claim) => claim.evidenceLevel)),
      answer:
        'Observed actors: ' +
        (bundle.actors.length > 0 ? bundle.actors.join(', ') : 'none recorded') +
        '. Target resources: ' +
        (bundle.resources.length > 0 ? bundle.resources.join(', ') : 'none recorded') +
        '.',
      claims,
      visibilityGaps: bundle.visibilityGaps,
      followUpQuestions: buildFollowUps(question),
    };
  }

  // Default: chronological timeline & evidence summary
  if (bundle.timeline.length === 0 && detectionFacts.length === 0) {
    return {
      incidentId: bundle.incidentId,
      question,
      mode: 'deterministic',
      confidence: 'unknown',
      answer: 'No detections or event envelopes were available to reconstruct incident ' + bundle.incidentId + '.',
      claims: [],
      visibilityGaps: bundle.visibilityGaps,
      followUpQuestions: buildFollowUps(question),
    };
  }

  const timelineClaims: InvestigationClaim[] =
    bundle.timeline.length > 0
      ? bundle.timeline.map((entry) => ({
          statement:
            entry.timestamp +
            ' [' +
            entry.domain +
            '] ' +
            entry.actor +
            ' performed ' +
            entry.action +
            ' on ' +
            entry.resource +
            ' — ' +
            entry.description,
          tier: 'evidence',
          evidenceLevel: entry.evidenceLevel,
          citations: [entry.eventId],
        }))
      : detectionFacts.map((fact) => ({
          statement: fact.statement,
          tier: 'evidence',
          evidenceLevel: fact.evidenceLevel,
          citations: fact.sourceIds,
        }));

  return {
    incidentId: bundle.incidentId,
    question,
    mode: 'deterministic',
    confidence: highestConfidenceFromLevels(timelineClaims.map((claim) => claim.evidenceLevel)),
    answer:
      bundle.title +
      ' — ' +
      detectionFacts.length +
      ' detection(s) and ' +
      linkFacts.length +
      ' correlation link(s) reconstructed with ' +
      bundle.impactLevel.toUpperCase() +
      ' impact (' +
      bundle.blastRadiusScore +
      '/100).',
    claims: timelineClaims,
    visibilityGaps: bundle.visibilityGaps,
    followUpQuestions: buildFollowUps(question),
  };
}

export function validateInvestigationResponse(
  raw: unknown,
  bundle: EvidenceBundle,
  question: string,
  mode: 'deterministic' | 'llm',
): InvestigationResponse | null {
  if (typeof raw !== 'object' || raw === null) {
    return null;
  }

  const record = raw as Record<string, unknown>;
  const answer = record['answer'];
  if (typeof answer !== 'string' || answer.trim().length === 0) {
    return null;
  }

  const allowedSet = new Set(bundle.allowedCitations);
  const rawClaims = Array.isArray(record['claims']) ? record['claims'] : [];
  const claims: InvestigationClaim[] = [];

  for (const item of rawClaims) {
    if (typeof item !== 'object' || item === null) {
      continue;
    }
    const c = item as Record<string, unknown>;
    if (typeof c['statement'] !== 'string' || c['statement'].trim().length === 0) {
      continue;
    }
    const rawCitations = Array.isArray(c['citations'])
      ? c['citations'].filter((entry): entry is string => typeof entry === 'string')
      : [];
    const safeCitations = sanitizeCitations(rawCitations, allowedSet);
    const tier: InvestigationClaimTier = isValidTier(c['tier']) ? c['tier'] : 'inference';
    const evidenceLevel: EvidenceLevel =
      safeCitations.length === 0 && tier === 'evidence'
        ? 'unknown'
        : isValidEvidenceLevel(c['evidenceLevel'])
          ? c['evidenceLevel']
          : 'unknown';

    claims.push({
      statement: c['statement'].trim(),
      tier,
      evidenceLevel,
      citations: safeCitations,
    });
  }

  const confidence: InvestigationConfidence = isValidConfidence(record['confidence'])
    ? record['confidence']
    : claims.some((c) => c.evidenceLevel === 'confirmed')
      ? 'confirmed'
      : claims.some((c) => c.evidenceLevel === 'suspected')
        ? 'suspected'
        : 'unknown';

  const followUps = Array.isArray(record['followUpQuestions'])
    ? record['followUpQuestions']
        .filter((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0)
        .slice(0, 3)
    : buildFollowUps(question);

  return {
    incidentId: bundle.incidentId,
    question,
    mode,
    confidence,
    answer: answer.trim(),
    claims,
    visibilityGaps: bundle.visibilityGaps,
    followUpQuestions: followUps.length > 0 ? followUps : buildFollowUps(question),
  };
}

export function createGeminiInvestigatorProvider(options: GeminiProviderOptions): InvestigatorProvider {
  const model = options.model ?? 'gemini-3.5-flash-lite';
  const timeoutMs = options.timeoutMs ?? 10000;

  return {
    name: 'gemini:' + model,
    async answer(bundle: EvidenceBundle, question: string): Promise<InvestigationResponse> {
      const endpoint =
        'https://generativelanguage.googleapis.com/v1beta/models/' +
        encodeURIComponent(model) +
        ':generateContent?key=' +
        encodeURIComponent(options.apiKey);

      const systemPrompt = [
        'You are Sentinel AI Investigator.',
        'Answer ONLY using the provided JSON EvidenceBundle.',
        'Never invent events, actors, data exfiltration, or causal links not present in the bundle.',
        'If evidence is insufficient, set confidence to "unknown" and explain what is missing.',
        'Every citation ID in claims[].citations MUST come verbatim from allowedCitations.',
        'Respond strictly as JSON matching:',
        '{"answer":string,"confidence":"confirmed"|"suspected"|"unknown","claims":[{"statement":string,"tier":"evidence"|"derived_fact"|"inference","evidenceLevel":"confirmed"|"suspected"|"not_detected"|"unknown","citations":string[]}],"followUpQuestions":string[]}',
      ].join(' ');

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(timeoutMs),
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [
            {
              role: 'user',
              parts: [
                {
                  text:
                    'Question: ' +
                    question +
                    '\n\nEvidenceBundle:\n' +
                    JSON.stringify(bundle),
                },
              ],
            },
          ],
          generationConfig: {
            responseMimeType: 'application/json',
            temperature: 0.1,
          },
        }),
      });

      if (!response.ok) {
        let reason = 'HTTP ' + String(response.status);
        try {
          const errBody = (await response.json()) as { error?: { message?: string } };
          if (typeof errBody.error?.message === 'string' && errBody.error.message.trim().length > 0) {
            reason += ': ' + errBody.error.message.trim().slice(0, 200);
          }
        } catch {
          // keep HTTP status only if error body is not JSON
        }
        throw new Error('Gemini API returned ' + reason);
      }

      const payload = (await response.json()) as {
        candidates?: Array<{
          content?: {
            parts?: Array<{ text?: string }>;
          };
        }>;
      };
      const text = payload.candidates?.[0]?.content?.parts?.[0]?.text;
      if (typeof text !== 'string' || text.trim().length === 0) {
        throw new Error('Gemini API returned an empty response');
      }

      const parsed: unknown = JSON.parse(text);
      const validated = validateInvestigationResponse(parsed, bundle, question, 'llm');
      if (validated === null) {
        throw new Error('Gemini API response failed schema validation');
      }

      return {
        ...validated,
        providerNote: 'Generated by ' + model + ' grounded strictly in Sentinel evidence bundle.',
      };
    },
  };
}

export async function investigateIncident(
  input: InvestigateIncidentInput,
  provider?: InvestigatorProvider,
): Promise<InvestigationResponse> {
  const bundle = buildEvidenceBundle(input.incident, input.events, input.graph, input.story, input.impact);

  if (provider === undefined) {
    return {
      ...deterministicInvestigate(bundle, input.question),
      providerNote: 'Answered locally using deterministic evidence rules (no external LLM configured).',
    };
  }

  try {
    return await provider.answer(bundle, input.question);
  } catch (error: unknown) {
    return {
      ...deterministicInvestigate(bundle, input.question),
      providerNote:
        'External AI provider (' +
        provider.name +
        ') unavailable (' +
        (error instanceof Error ? error.message : String(error)) +
        '); answered using deterministic evidence rules.',
    };
  }
}
