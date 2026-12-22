import type { EvidenceLevel, SentinelEvent } from '@sentinel/event-schema';
import type { CorrelatedIncident } from '@sentinel/correlation-engine';
import type {
  AffectedAsset,
  AffectedAssetKind,
  ExposedCapability,
  ImpactAssessment,
  ImpactCategory,
  ImpactDomain,
  ImpactLevel,
} from './types.js';

const EVIDENCE_RANK: Record<EvidenceLevel, number> = {
  confirmed: 4,
  suspected: 3,
  not_detected: 2,
  unknown: 1,
};

interface CapabilitySpec {
  category: ImpactCategory;
  label: string;
  confirmedWeight: number;
  suspectedWeight: number;
  rationale: string;
  priority: string;
}

const CAPABILITY_SPECS: Record<ImpactCategory, CapabilitySpec> = {
  privilege_escalation: {
    category: 'privilege_escalation',
    label: 'Cloud IAM Privilege Escalation',
    confirmedWeight: 40,
    suspectedWeight: 20,
    rationale: 'IAM policy modification may grant unauthorized roles or administrative bindings on target cloud resources.',
    priority: 'Audit and revert unauthorized IAM policy bindings on affected cloud resources',
  },
  credential_exposure: {
    category: 'credential_exposure',
    label: 'Persistent Credential Exposure',
    confirmedWeight: 30,
    suspectedWeight: 15,
    rationale: 'Unexpected API key creation introduces persistent programmatic access until revoked and rotated.',
    priority: 'Revoke and rotate newly created API keys and inspect downstream key usage',
  },
  service_expansion: {
    category: 'service_expansion',
    label: 'Cloud Attack Surface Expansion',
    confirmedWeight: 20,
    suspectedWeight: 10,
    rationale: 'Activating a previously unused cloud API widens available compute, storage, or control-plane capabilities.',
    priority: 'Disable unexpectedly activated cloud services if not tied to an approved deployment',
  },
  sensitive_data_access: {
    category: 'sensitive_data_access',
    label: 'Sensitive Endpoint Exposure',
    confirmedWeight: 20,
    suspectedWeight: 10,
    rationale: 'Accessing administrative, credential, or secret-bearing routes risks credential leakage or privileged control.',
    priority: 'Inspect access logs and responses for sensitive administrative and credential endpoints',
  },
  authentication_pressure: {
    category: 'authentication_pressure',
    label: 'Authentication Abuse Pressure',
    confirmedWeight: 15,
    suspectedWeight: 10,
    rationale: 'Failed or repeated authentication attempts indicate credential stuffing, brute force, or account probing.',
    priority: 'Enforce rate limiting, MFA verification, and source blocking on targeted accounts',
  },
  authorization_bypass_attempt: {
    category: 'authorization_bypass_attempt',
    label: 'Authorization Bypass Attempts',
    confirmedWeight: 15,
    suspectedWeight: 10,
    rationale: 'Denied authorization checks indicate attempts to access protected actions beyond assigned privileges.',
    priority: 'Review RBAC permissions and audit requests from the denied actor or source IP',
  },
  anomalous_surface_access: {
    category: 'anomalous_surface_access',
    label: 'Unseen Endpoint Probing',
    confirmedWeight: 10,
    suspectedWeight: 5,
    rationale: 'Requests targeting endpoints absent from the baseline may reflect reconnaissance or newly exposed routes.',
    priority: 'Confirm whether newly accessed endpoints belong to an approved release or unexpected probing',
  },
};

function higherEvidence(left: EvidenceLevel, right: EvidenceLevel): EvidenceLevel {
  return EVIDENCE_RANK[left] >= EVIDENCE_RANK[right] ? left : right;
}

function resolveImpactDomain(sourceType: string): ImpactDomain | 'unknown' {
  if (sourceType === 'gcp' || sourceType === 'cloud') {
    return 'cloud';
  }
  if (sourceType === 'application' || sourceType === 'express' || sourceType === 'fastify') {
    return 'application';
  }
  if (sourceType === 'identity') {
    return 'identity';
  }
  return 'unknown';
}

function mapRuleToCategory(ruleId: string): ImpactCategory | null {
  switch (ruleId) {
    case 'unexpected-iam-change':
      return 'privilege_escalation';
    case 'unexpected-api-key-created':
      return 'credential_exposure';
    case 'unused-service-activation':
      return 'service_expansion';
    case 'sensitive-endpoint-access':
      return 'sensitive_data_access';
    case 'authentication-failure':
    case 'repeated-authentication-failures':
      return 'authentication_pressure';
    case 'authorization-denied':
    case 'repeated-authorization-failures':
      return 'authorization_bypass_attempt';
    case 'unseen-endpoint':
      return 'anomalous_surface_access';
    default:
      return null;
  }
}

function defaultDomainForRule(ruleId: string): ImpactDomain {
  if (ruleId === 'unexpected-iam-change' || ruleId === 'unused-service-activation') {
    return 'cloud';
  }
  return 'application';
}

function classifyActorAsset(actorId: string, eventDomain: ImpactDomain | 'unknown'): {
  kind: AffectedAssetKind;
  domain: ImpactDomain | 'unknown';
} {
  if (actorId.toLowerCase().includes('.gserviceaccount.com')) {
    return { kind: 'service_account', domain: 'cloud' };
  }
  return { kind: 'actor', domain: eventDomain };
}

function classifyResourceAsset(resourceId: string, eventDomain: ImpactDomain | 'unknown'): {
  kind: AffectedAssetKind;
  domain: ImpactDomain | 'unknown';
} {
  if (resourceId.includes('/services/')) {
    return { kind: 'cloud_service', domain: 'cloud' };
  }
  if (resourceId.includes('projects/')) {
    return { kind: 'cloud_project', domain: 'cloud' };
  }
  if (resourceId.startsWith('/')) {
    return { kind: 'endpoint', domain: eventDomain === 'unknown' ? 'application' : eventDomain };
  }
  return { kind: 'resource', domain: eventDomain };
}

function upsertAsset(
  assetsByKey: Map<string, AffectedAsset>,
  id: string,
  kind: AffectedAssetKind,
  domain: ImpactDomain | 'unknown',
  exposure: EvidenceLevel,
): void {
  const key = kind + ':' + id;
  const existing = assetsByKey.get(key);
  if (existing === undefined) {
    assetsByKey.set(key, { id, kind, domain, exposure });
    return;
  }
  assetsByKey.set(key, {
    ...existing,
    domain: existing.domain === 'unknown' ? domain : existing.domain,
    exposure: higherEvidence(existing.exposure, exposure),
  });
}

function resolveImpactLevel(
  score: number,
  crossDomainContainmentBroken: boolean,
  capabilities: ExposedCapability[],
): ImpactLevel {
  if (capabilities.length === 0 || score === 0) {
    return 'unknown';
  }
  const hasConfirmedPrivilegeEscalation = capabilities.some(
    (cap) => cap.category === 'privilege_escalation' && cap.evidenceLevel === 'confirmed',
  );
  if (score >= 75 || (crossDomainContainmentBroken && hasConfirmedPrivilegeEscalation)) {
    return 'critical';
  }
  if (score >= 45) {
    return 'high';
  }
  if (score >= 20) {
    return 'medium';
  }
  return 'low';
}

export function analyzeImpact(incident: CorrelatedIncident, events: SentinelEvent[]): ImpactAssessment {
  const eventsById = new Map<string, SentinelEvent>();
  for (const event of events) {
    eventsById.set(event.id, event);
  }

  const domainsSet = new Set<ImpactDomain>();
  const capabilitiesByKey = new Map<string, ExposedCapability>();
  const assetsByKey = new Map<string, AffectedAsset>();
  const visibilityGaps: string[] = [];
  let missingEnvelopeCount = 0;

  for (const detection of incident.detections) {
    const relatedEvents: SentinelEvent[] = [];
    for (const eventId of detection.sourceEventIds) {
      const event = eventsById.get(eventId);
      if (event === undefined) {
        missingEnvelopeCount += 1;
        continue;
      }
      relatedEvents.push(event);
    }

    const category = mapRuleToCategory(detection.ruleId);
    let detectionDomain: ImpactDomain = defaultDomainForRule(detection.ruleId);

    for (const event of relatedEvents) {
      const eventDomain = resolveImpactDomain(event.source.type);
      if (eventDomain !== 'unknown') {
        domainsSet.add(eventDomain);
        detectionDomain = eventDomain;
      }

      if (event.actor?.id !== undefined) {
        const actorClass = classifyActorAsset(event.actor.id, eventDomain);
        upsertAsset(assetsByKey, event.actor.id, actorClass.kind, actorClass.domain, detection.evidenceLevel);
      }

      const targetResource = event.resource?.id ?? event.action.target;
      if (targetResource !== undefined) {
        const resourceClass = classifyResourceAsset(targetResource, eventDomain);
        upsertAsset(assetsByKey, targetResource, resourceClass.kind, resourceClass.domain, detection.evidenceLevel);
      }
    }

    if (category !== null) {
      const spec = CAPABILITY_SPECS[category];
      const capKey = category + ':' + detectionDomain;
      const existing = capabilitiesByKey.get(capKey);
      if (existing === undefined) {
        capabilitiesByKey.set(capKey, {
          category: spec.category,
          label: spec.label,
          domain: detectionDomain,
          evidenceLevel: detection.evidenceLevel,
          supportingDetectionIds: [detection.id],
          rationale: spec.rationale,
        });
      } else {
        capabilitiesByKey.set(capKey, {
          ...existing,
          evidenceLevel: higherEvidence(existing.evidenceLevel, detection.evidenceLevel),
          supportingDetectionIds: existing.supportingDetectionIds.includes(detection.id)
            ? existing.supportingDetectionIds
            : [...existing.supportingDetectionIds, detection.id],
        });
      }
    }
  }

  const exposedCapabilities = Array.from(capabilitiesByKey.values());
  const crossDomainContainmentBroken = incident.links.some((link) => link.type === 'cross_domain');

  let score = 0;
  for (const capability of exposedCapabilities) {
    const spec = CAPABILITY_SPECS[capability.category];
    if (capability.evidenceLevel === 'confirmed') {
      score += spec.confirmedWeight;
    } else if (capability.evidenceLevel === 'suspected') {
      score += spec.suspectedWeight;
    }
  }

  if (crossDomainContainmentBroken && score > 0) {
    score += 20;
  }

  const blastRadiusScore = Math.min(100, score);
  const affectedDomains = Array.from(domainsSet).sort();
  const affectedAssets = Array.from(assetsByKey.values());

  if (missingEnvelopeCount > 0) {
    visibilityGaps.push(
      missingEnvelopeCount +
        ' linked detection event envelope(s) were unavailable; asset and domain impact may be incomplete.',
    );
  }
  if (affectedDomains.length === 1 && affectedDomains[0] === 'application') {
    visibilityGaps.push(
      'No cloud-layer telemetry was observed in this incident; downstream cloud impact is unknown.',
    );
  } else if (affectedDomains.length === 1 && affectedDomains[0] === 'cloud') {
    visibilityGaps.push(
      'No application-layer telemetry was observed in this incident; initial application entry point is unknown.',
    );
  } else if (affectedDomains.length === 0) {
    visibilityGaps.push('No event telemetry domains were resolved for this incident.');
  }

  const impactLevel = resolveImpactLevel(blastRadiusScore, crossDomainContainmentBroken, exposedCapabilities);

  const recommendedPriorities: string[] = [];
  const seenPriorities = new Set<string>();
  const sortedCapabilities = [...exposedCapabilities].sort((left, right) => {
    const leftSpec = CAPABILITY_SPECS[left.category];
    const rightSpec = CAPABILITY_SPECS[right.category];
    return rightSpec.confirmedWeight - leftSpec.confirmedWeight;
  });

  for (const capability of sortedCapabilities) {
    const priority = CAPABILITY_SPECS[capability.category].priority;
    if (!seenPriorities.has(priority)) {
      seenPriorities.add(priority);
      recommendedPriorities.push(priority);
    }
  }

  if (crossDomainContainmentBroken) {
    recommendedPriorities.unshift(
      'Isolate shared credentials and identities bridging application and cloud boundaries immediately',
    );
  }

  const summary =
    impactLevel === 'unknown'
      ? 'Insufficient evidence to determine blast radius for incident ' + incident.id + '.'
      : 'Assessed ' +
        impactLevel.toUpperCase() +
        ' impact (blast radius score ' +
        blastRadiusScore +
        '/100) across ' +
        (affectedDomains.length > 0 ? affectedDomains.join(' and ') : 'unknown') +
        ' domain(s) with ' +
        exposedCapabilities.length +
        ' distinct exposed capability area(s) and ' +
        affectedAssets.length +
        ' affected asset(s).' +
        (crossDomainContainmentBroken ? ' Cross-domain containment boundary was crossed.' : '');

  return {
    incidentId: incident.id,
    impactLevel,
    blastRadiusScore,
    affectedDomains,
    crossDomainContainmentBroken,
    exposedCapabilities,
    affectedAssets,
    visibilityGaps,
    summary,
    recommendedPriorities,
  };
}
