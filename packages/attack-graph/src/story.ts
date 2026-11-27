import type { SentinelEvent } from '@sentinel/event-schema';
import type { CorrelatedIncident } from '@sentinel/correlation-engine';
import type { AttackGraph, AttackStory, AttackTimelineEntry } from './types.js';

function resolveDomain(sourceType: string): 'application' | 'cloud' | 'identity' | 'unknown' {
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

export function generateAttackStory(
  graph: AttackGraph,
  incident: CorrelatedIncident,
  events: SentinelEvent[],
): AttackStory {
  const eventsById = new Map<string, SentinelEvent>();
  for (const event of events) {
    eventsById.set(event.id, event);
  }

  const timeline: AttackTimelineEntry[] = [];
  const actorsSet = new Set<string>();
  const resourcesSet = new Set<string>();

  const evidenceSummary = {
    confirmed: 0,
    suspected: 0,
    not_detected: 0,
    unknown: 0,
  };

  for (const detection of incident.detections) {
    evidenceSummary[detection.evidenceLevel] += 1;

    for (const eventId of detection.sourceEventIds) {
      const event = eventsById.get(eventId);
      if (event === undefined) {
        continue;
      }

      const actor = event.actor?.id ?? 'unknown_actor';
      const resource = event.resource?.id ?? event.action.target ?? 'unknown_resource';

      if (event.actor?.id !== undefined) {
        actorsSet.add(event.actor.id);
      }
      if (event.resource?.id !== undefined) {
        resourcesSet.add(event.resource.id);
      } else if (event.action.target !== undefined) {
        resourcesSet.add(event.action.target);
      }

      timeline.push({
        timestamp: event.timestamp,
        domain: resolveDomain(event.source.type),
        action: event.action.type,
        actor,
        resource,
        evidenceLevel: detection.evidenceLevel,
        description: detection.description,
        eventId: event.id,
      });
    }
  }

  timeline.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

  const hasCrossDomain = incident.links.some((l) => l.type === 'cross_domain');
  const hasConfirmedIam = incident.detections.some(
    (d) => d.ruleId === 'unexpected-iam-change' && d.evidenceLevel === 'confirmed',
  );
  const hasApiKeyCreated = incident.detections.some((d) => d.ruleId === 'unexpected-api-key-created');

  let severity: 'critical' | 'high' | 'medium' | 'low' = 'low';
  if (hasCrossDomain && hasConfirmedIam) {
    severity = 'critical';
  } else if (hasConfirmedIam || hasApiKeyCreated || evidenceSummary.confirmed > 0) {
    severity = 'high';
  } else if (evidenceSummary.suspected > 0) {
    severity = 'medium';
  }

  const title = hasCrossDomain
    ? 'Cross-Domain Compromise: Application Credential Abuse to Cloud Privilege Escalation'
    : hasConfirmedIam
      ? 'Privilege Escalation: Unexpected Cloud IAM Mutation Observed'
      : hasApiKeyCreated
        ? 'Credential Creation: Unexpected API Key Generated'
        : 'Security Incident: Correlated Suspicious Activity Observed';

  const actors = Array.from(actorsSet);
  const resources = Array.from(resourcesSet);

  const recommendedRemediation: string[] = [];
  if (hasApiKeyCreated) {
    recommendedRemediation.push('Immediately revoke and rotate all newly created application and service API keys');
  }
  if (hasConfirmedIam) {
    recommendedRemediation.push('Audit and revert unauthorized IAM policy bindings on affected cloud resources');
    recommendedRemediation.push('Inspect service account audit logs for subsequent administrative operations');
  }
  if (actors.length > 0) {
    recommendedRemediation.push('Suspend or isolate credentials associated with actor(s): ' + actors.join(', '));
  }
  if (recommendedRemediation.length === 0) {
    recommendedRemediation.push('Review associated application routes and verify service telemetry');
  }

  const summary =
    'Correlated incident ' +
    incident.id +
    ' comprising ' +
    incident.detections.length +
    ' detection(s) across ' +
    timeline.length +
    ' telemetry event(s). ' +
    (hasCrossDomain
      ? 'Identified cross-domain progression linking application activity with cloud infrastructure impact.'
      : 'Identified single-domain security anomalies.');

  let markdown = '# Incident Report: ' + title + '\n\n';
  markdown += '### Executive Summary\n';
  markdown += summary + '\n\n';
  markdown += '- **Incident ID**: `' + incident.id + '`\n';
  markdown += '- **Severity**: **' + severity.toUpperCase() + '**\n';
  markdown +=
    '- **Evidence Status**: ' +
    evidenceSummary.confirmed +
    ' Confirmed, ' +
    evidenceSummary.suspected +
    ' Suspected\n';
  markdown +=
    '- **Affected Actors**: ' +
    (actors.length > 0 ? actors.map((a) => '`' + a + '`').join(', ') : 'None identified') +
    '\n';
  markdown +=
    '- **Target Resources**: ' +
    (resources.length > 0 ? resources.map((r) => '`' + r + '`').join(', ') : 'None identified') +
    '\n\n';

  markdown += '### Chronological Attack Progression\n\n';
  markdown += '| Timestamp | Domain | Action | Actor | Resource | Evidence |\n';
  markdown += '|---|---|---|---|---|---|\n';
  for (const entry of timeline) {
    markdown +=
      '| ' +
      entry.timestamp +
      ' | ' +
      entry.domain.toUpperCase() +
      ' | `' +
      entry.action +
      '` | `' +
      entry.actor +
      '` | `' +
      entry.resource +
      '` | **' +
      entry.evidenceLevel.toUpperCase() +
      '** |\n';
  }
  markdown += '\n';

  markdown += '### Evidence Breakdown & Correlation Links\n\n';
  for (const link of incident.links) {
    markdown += '- **' + link.type.toUpperCase() + '**: ' + link.evidence + '\n';
  }
  markdown += '\n';

  markdown += '### Immediate Remediation Actions\n\n';
  for (let i = 0; i < recommendedRemediation.length; i += 1) {
    markdown += i + 1 + '. ' + recommendedRemediation[i] + '\n';
  }

  return {
    incidentId: incident.id,
    title,
    summary,
    severity,
    confidence: 1.0,
    timeline,
    actors,
    resources,
    evidenceSummary,
    narrativeMarkdown: markdown,
    recommendedRemediation,
  };
}
