import type { SentinelEvent } from '@sentinel/event-schema';
import type { CorrelatedIncident } from '@sentinel/correlation-engine';
import type {
  ImpactDomain,
  RemediationCheck,
  RemediationCheckKind,
  RemediationCheckStatus,
  RemediationVerificationReport,
} from './types.js';

const DEFAULT_OBSERVATION_WINDOW_MS = 15 * 60 * 1000;

export interface VerifyRemediationOptions {
  now?: Date;
  incidentFallbackTime?: Date;
  observationWindowMs?: number;
}

function resolveDomain(sourceType: string): ImpactDomain | 'unknown' {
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

function isIamMutation(event: SentinelEvent): boolean {
  if (event.action.category !== 'iam') {
    return false;
  }
  const type = event.action.type.toLowerCase();
  if (type.includes('get') || type.includes('list') || type.includes('describe') || type.includes('testiampermissions')) {
    return false;
  }
  return (
    type.includes('setiampolicy') ||
    type.includes('role') ||
    type.includes('serviceaccount') ||
    type.includes('member') ||
    type.includes('binding') ||
    type.includes('policy')
  );
}

function isApiKeyCreate(event: SentinelEvent): boolean {
  return (
    event.action.type === 'api_key.create' ||
    (event.action.category === 'api_key' && event.action.type.toLowerCase().includes('createapikey'))
  );
}

function isServiceEnable(event: SentinelEvent): boolean {
  const type = event.action.type.toLowerCase();
  return (
    event.action.category === 'service_management' &&
    (type.includes('enableservice') || type.includes('activate') || type.includes('enable'))
  );
}

function evaluateCheck(params: {
  id: string;
  kind: RemediationCheckKind;
  title: string;
  domain: ImpactDomain;
  domainEvents: SentinelEvent[];
  recurrences: SentinelEvent[];
  windowElapsed: boolean;
  observationWindowMinutes: number;
}): RemediationCheck {
  const { id, kind, title, domain, domainEvents, recurrences, windowElapsed, observationWindowMinutes } = params;

  if (recurrences.length > 0) {
    return {
      id,
      kind,
      title,
      domain,
      status: 'regressed',
      rationale:
        'Observed ' +
        recurrences.length +
        ' post-incident recurrence event(s) in the ' +
        domain +
        ' domain after the incident window.',
      evidenceEventIds: recurrences.map((event) => event.id).slice(0, 10),
      observedDomainEvents: domainEvents.length,
      matchingRecurrenceCount: recurrences.length,
    };
  }

  if (domainEvents.length === 0) {
    return {
      id,
      kind,
      title,
      domain,
      status: 'unknown',
      rationale:
        'No post-incident ' +
        domain +
        ' telemetry has been received yet; cannot confirm remediation while the domain is silent.',
      evidenceEventIds: [],
      observedDomainEvents: 0,
      matchingRecurrenceCount: 0,
    };
  }

  if (!windowElapsed) {
    return {
      id,
      kind,
      title,
      domain,
      status: 'pending',
      rationale:
        'Active ' +
        domain +
        ' telemetry observed (' +
        domainEvents.length +
        ' event(s)) with no recurrence so far; waiting for the ' +
        observationWindowMinutes +
        '-minute observation window to close.',
      evidenceEventIds: [],
      observedDomainEvents: domainEvents.length,
      matchingRecurrenceCount: 0,
    };
  }

  return {
    id,
    kind,
    title,
    domain,
    status: 'verified',
    rationale:
      'Active ' +
      domain +
      ' telemetry observed (' +
      domainEvents.length +
      ' event(s)) across the ' +
      observationWindowMinutes +
      '-minute observation window with zero recurrence.',
    evidenceEventIds: [],
    observedDomainEvents: domainEvents.length,
    matchingRecurrenceCount: 0,
  };
}

function rollupStatus(checks: RemediationCheck[]): RemediationCheckStatus {
  if (checks.length === 0) {
    return 'unknown';
  }
  if (checks.some((check) => check.status === 'regressed')) {
    return 'regressed';
  }
  if (checks.some((check) => check.status === 'unknown')) {
    return 'unknown';
  }
  if (checks.some((check) => check.status === 'pending')) {
    return 'pending';
  }
  return 'verified';
}

export function resolveIncidentEndedAt(incidentEvents: SentinelEvent[], fallbackTime?: Date): Date {
  let latestMs = -Infinity;
  for (const event of incidentEvents) {
    const parsed = Date.parse(event.timestamp);
    if (!Number.isNaN(parsed) && parsed > latestMs) {
      latestMs = parsed;
    }
  }
  if (latestMs !== -Infinity) {
    return new Date(latestMs);
  }
  return fallbackTime ?? new Date();
}

export function verifyRemediation(
  incident: CorrelatedIncident,
  incidentEvents: SentinelEvent[],
  postIncidentEvents: SentinelEvent[],
  options?: VerifyRemediationOptions,
): RemediationVerificationReport {
  const now = options?.now ?? new Date();
  const observationWindowMs = options?.observationWindowMs ?? DEFAULT_OBSERVATION_WINDOW_MS;
  const observationWindowMinutes = Math.max(1, Math.round(observationWindowMs / 60000));
  const incidentEndedAt = resolveIncidentEndedAt(incidentEvents, options?.incidentFallbackTime);
  const endedAtMs = incidentEndedAt.getTime();
  const windowElapsed = now.getTime() - endedAtMs >= observationWindowMs;

  const incidentEventIds = new Set(incidentEvents.map((event) => event.id));
  const relevantPostEvents = postIncidentEvents.filter((event) => {
    if (incidentEventIds.has(event.id)) {
      return false;
    }
    const ts = Date.parse(event.timestamp);
    return !Number.isNaN(ts) && ts > endedAtMs;
  });

  const eventsByDomain = new Map<ImpactDomain, SentinelEvent[]>();
  eventsByDomain.set('application', []);
  eventsByDomain.set('cloud', []);
  eventsByDomain.set('identity', []);
  for (const event of relevantPostEvents) {
    const domain = resolveDomain(event.source.type);
    if (domain !== 'unknown') {
      eventsByDomain.get(domain)?.push(event);
    }
  }

  const ruleIds = new Set(incident.detections.map((detection) => detection.ruleId));
  const actors = new Set<string>();
  const sensitiveTargets = new Set<string>();
  const cloudResources = new Set<string>();
  let hasAppApiKey = false;
  let hasCloudApiKey = false;

  for (const event of incidentEvents) {
    if (event.actor?.id !== undefined) {
      actors.add(event.actor.id);
    }
    const domain = resolveDomain(event.source.type);
    if (domain === 'cloud' && event.resource?.id !== undefined) {
      cloudResources.add(event.resource.id);
    }
    if (event.action.category === 'http' && event.action.target !== undefined && ruleIds.has('sensitive-endpoint-access')) {
      sensitiveTargets.add(event.action.target);
    }
    if (isApiKeyCreate(event)) {
      if (domain === 'cloud') {
        hasCloudApiKey = true;
      } else {
        hasAppApiKey = true;
      }
    }
  }

  const checks: RemediationCheck[] = [];

  if (actors.size > 0) {
    const primaryDomain: ImpactDomain = incidentEvents.some((event) => resolveDomain(event.source.type) === 'cloud')
      ? 'cloud'
      : 'application';
    const actorList = Array.from(actors);
    const recurrences = relevantPostEvents.filter(
      (event) => event.actor?.id !== undefined && actors.has(event.actor.id),
    );
    const actorDomains = new Set<ImpactDomain>();
    for (const event of incidentEvents) {
      if (event.actor?.id !== undefined && actors.has(event.actor.id)) {
        const domain = resolveDomain(event.source.type);
        if (domain !== 'unknown') {
          actorDomains.add(domain);
        }
      }
    }
    const scopedDomainEvents = relevantPostEvents.filter((event) => {
      const domain = resolveDomain(event.source.type);
      return domain !== 'unknown' && actorDomains.has(domain);
    });

    checks.push(
      evaluateCheck({
        id: 'chk_actor_containment',
        kind: 'actor_containment',
        title: 'Actor containment (' + actorList.join(', ') + ')',
        domain: primaryDomain,
        domainEvents: scopedDomainEvents,
        recurrences,
        windowElapsed,
        observationWindowMinutes,
      }),
    );
  }

  if (ruleIds.has('unexpected-iam-change')) {
    const cloudEvents = eventsByDomain.get('cloud') ?? [];
    const recurrences = cloudEvents.filter((event) => {
      if (!isIamMutation(event)) {
        return false;
      }
      if (cloudResources.size === 0 || event.resource?.id === undefined) {
        return true;
      }
      return cloudResources.has(event.resource.id);
    });

    checks.push(
      evaluateCheck({
        id: 'chk_iam_stability',
        kind: 'iam_binding_stability',
        title: 'No further unauthorized IAM policy mutations',
        domain: 'cloud',
        domainEvents: cloudEvents,
        recurrences,
        windowElapsed,
        observationWindowMinutes,
      }),
    );
  }

  if (ruleIds.has('unexpected-api-key-created')) {
    if (hasAppApiKey || !hasCloudApiKey) {
      const appEvents = eventsByDomain.get('application') ?? [];
      checks.push(
        evaluateCheck({
          id: 'chk_api_key_app',
          kind: 'api_key_activity',
          title: 'No further application API key creations',
          domain: 'application',
          domainEvents: appEvents,
          recurrences: appEvents.filter((event) => isApiKeyCreate(event)),
          windowElapsed,
          observationWindowMinutes,
        }),
      );
    }
    if (hasCloudApiKey) {
      const cloudEvents = eventsByDomain.get('cloud') ?? [];
      checks.push(
        evaluateCheck({
          id: 'chk_api_key_cloud',
          kind: 'api_key_activity',
          title: 'No further cloud API key creations',
          domain: 'cloud',
          domainEvents: cloudEvents,
          recurrences: cloudEvents.filter((event) => isApiKeyCreate(event)),
          windowElapsed,
          observationWindowMinutes,
        }),
      );
    }
  }

  if (ruleIds.has('sensitive-endpoint-access')) {
    const appEvents = eventsByDomain.get('application') ?? [];
    const recurrences = appEvents.filter(
      (event) =>
        event.action.category === 'http' &&
        event.action.target !== undefined &&
        (sensitiveTargets.size === 0 || sensitiveTargets.has(event.action.target)),
    );

    checks.push(
      evaluateCheck({
        id: 'chk_sensitive_endpoints',
        kind: 'sensitive_endpoint_access',
        title:
          sensitiveTargets.size > 0
            ? 'No repeat access to sensitive endpoint(s): ' + Array.from(sensitiveTargets).join(', ')
            : 'No repeat access to sensitive endpoints',
        domain: 'application',
        domainEvents: appEvents,
        recurrences,
        windowElapsed,
        observationWindowMinutes,
      }),
    );
  }

  if (ruleIds.has('unused-service-activation')) {
    const cloudEvents = eventsByDomain.get('cloud') ?? [];
    checks.push(
      evaluateCheck({
        id: 'chk_service_activation',
        kind: 'service_activation',
        title: 'No further unauthorized cloud service activations',
        domain: 'cloud',
        domainEvents: cloudEvents,
        recurrences: cloudEvents.filter((event) => isServiceEnable(event)),
        windowElapsed,
        observationWindowMinutes,
      }),
    );
  }

  const overallStatus = rollupStatus(checks);
  const regressedCount = checks.filter((check) => check.status === 'regressed').length;
  const verifiedCount = checks.filter((check) => check.status === 'verified').length;
  const unknownCount = checks.filter((check) => check.status === 'unknown').length;
  const pendingCount = checks.filter((check) => check.status === 'pending').length;

  const summary =
    'Remediation verification status: ' +
    overallStatus.toUpperCase() +
    ' (' +
    verifiedCount +
    ' verified, ' +
    regressedCount +
    ' regressed, ' +
    pendingCount +
    ' pending, ' +
    unknownCount +
    ' unknown) across ' +
    relevantPostEvents.length +
    ' post-incident event(s).';

  return {
    incidentId: incident.id,
    overallStatus,
    checkedAt: now.toISOString(),
    incidentEndedAt: incidentEndedAt.toISOString(),
    observationWindowMs,
    postIncidentEventCount: relevantPostEvents.length,
    checks,
    summary,
  };
}
