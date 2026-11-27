import { generateId } from '@sentinel/shared';
import type { DetectionRule } from './types.js';

export const unexpectedApiKeyRule: DetectionRule = {
  id: 'unexpected-api-key-created',
  description: 'An API key was created outside of a known deployment workflow',
  evaluate: (event) => {
    const isAppApiKeyCreate = event.action.type === 'api_key.create';
    const isGcpApiKeyCreate =
      event.action.category === 'api_key' && event.action.type.toLowerCase().includes('createapikey');
    if (!isAppApiKeyCreate && !isGcpApiKeyCreate) {
      return null;
    }
    return {
      id: generateId('det'),
      ruleId: 'unexpected-api-key-created',
      evidenceLevel: 'confirmed',
      description: 'API key creation event observed',
      sourceEventIds: [event.id],
    };
  },
};

export const authenticationFailureRule: DetectionRule = {
  id: 'authentication-failure',
  description: 'An authentication attempt failed',
  evaluate: (event) => {
    if (event.action.category !== 'authentication' || event.outcome.status !== 'failure') {
      return null;
    }
    return {
      id: generateId('det'),
      ruleId: 'authentication-failure',
      evidenceLevel: 'suspected',
      description: 'Failed authentication attempt observed',
      sourceEventIds: [event.id],
    };
  },
};

export const authorizationDeniedRule: DetectionRule = {
  id: 'authorization-denied',
  description: 'An authorization check denied access',
  evaluate: (event) => {
    if (event.action.category !== 'authorization' || event.outcome.status !== 'blocked') {
      return null;
    }
    return {
      id: generateId('det'),
      ruleId: 'authorization-denied',
      evidenceLevel: 'suspected',
      description: 'Denied authorization attempt observed',
      sourceEventIds: [event.id],
    };
  },
};

export const unexpectedIamMutationRule: DetectionRule = {
  id: 'unexpected-iam-change',
  description: 'An IAM policy modification was performed on a cloud resource',
  evaluate: (event) => {
    const isIamCategory = event.action.category === 'iam';
    const type = event.action.type.toLowerCase();
    const isRead =
      type.includes('get') ||
      type.includes('list') ||
      type.includes('describe') ||
      type.includes('testiampermissions');
    if (isRead) {
      return null;
    }
    const isIamMutation =
      isIamCategory &&
      (type.includes('setiampolicy') ||
        type.includes('role') ||
        type.includes('serviceaccount') ||
        type.includes('member') ||
        type.includes('binding') ||
        type.includes('policy'));
    if (!isIamMutation) {
      return null;
    }
    const isSuccess = event.outcome.status === 'success';
    return {
      id: generateId('det'),
      ruleId: 'unexpected-iam-change',
      evidenceLevel: isSuccess ? 'confirmed' : 'suspected',
      description: 'IAM policy change on resource ' + (event.action.target ?? event.resource?.id ?? 'unknown'),
      sourceEventIds: [event.id],
    };
  },
};

export const unusedServiceActivationRule: DetectionRule = {
  id: 'unused-service-activation',
  description: 'A cloud service was enabled or activated',
  evaluate: (event) => {
    const isServiceEnablement =
      event.action.category === 'service_management' &&
      (event.action.type.toLowerCase().includes('enableservice') ||
        event.action.type.toLowerCase().includes('activate') ||
        event.action.type.toLowerCase().includes('enable'));
    if (!isServiceEnablement) {
      return null;
    }
    const isSuccess = event.outcome.status === 'success';
    return {
      id: generateId('det'),
      ruleId: 'unused-service-activation',
      evidenceLevel: isSuccess ? 'confirmed' : 'suspected',
      description: 'Cloud service enabled: ' + (event.action.target ?? event.resource?.id ?? 'unknown'),
      sourceEventIds: [event.id],
    };
  },
};

const SENSITIVE_ENDPOINT_PATTERNS = [
  /^\/admin(\/|$)/i,
  /^\/api\/admin(\/|$)/i,
  /^\/api\/v\d+\/admin(\/|$)/i,
  /^\/credentials(\/|$)/i,
  /^\/secrets(\/|$)/i,
  /^\/\.env/i,
  /^\/\.git/i,
  /^\/internal(\/|$)/i,
  /^\/actuator(\/|$)/i,
];

export function isSensitiveEndpoint(target: string | undefined): boolean {
  if (target === undefined) {
    return false;
  }
  return SENSITIVE_ENDPOINT_PATTERNS.some((pattern) => pattern.test(target));
}

export const sensitiveEndpointAccessRule: DetectionRule = {
  id: 'sensitive-endpoint-access',
  description: 'Access was observed against a sensitive administrative or credential endpoint',
  evaluate: (event) => {
    if (event.action.category !== 'http' || !isSensitiveEndpoint(event.action.target)) {
      return null;
    }
    const isSuccess = event.outcome.status === 'success';
    return {
      id: generateId('det'),
      ruleId: 'sensitive-endpoint-access',
      evidenceLevel: isSuccess ? 'confirmed' : 'suspected',
      description: 'Access to sensitive endpoint ' + (event.action.target ?? 'unknown'),
      sourceEventIds: [event.id],
    };
  },
};

export const deterministicRules = [
  unexpectedApiKeyRule,
  authenticationFailureRule,
  authorizationDeniedRule,
  unexpectedIamMutationRule,
  unusedServiceActivationRule,
  sensitiveEndpointAccessRule,
];
