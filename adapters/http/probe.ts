import { constraintViolation, err, hostRulePort } from '#core/domain/index.js';
import {
  auditedEgress,
  usageMarkedEgress,
  type AuditAppendInput,
  type Clock,
  type EgressPort,
  type IdGenerator,
  type SecretProbePort,
  type SecretUsePort,
} from '#core/server/index.js';

import { prepareRequest } from './operations/prepare-request.js';

interface SecretProbeOptions {
  egress: EgressPort;
  auditEvents: { append: (event: AuditAppendInput) => Promise<unknown> };
  clock: Clock;
  ids: IdGenerator;
  maxRequestBytes: number;
  secretUse: SecretUsePort;
}

export const createSecretProbe = (options: SecretProbeOptions): SecretProbePort => {
  const egress = auditedEgress(usageMarkedEgress(options.egress, options.secretUse, options.clock), {
    auditEvents: options.auditEvents,
    clock: options.clock,
    ids: options.ids,
    operationRecordId: null,
    credentialId: null,
    callKind: 'probe',
    executionMode: null,
  });
  return {
    probe: async ({ pool, secret, request }) => {
      const candidates = request.host === undefined ? secret.hosts : secret.hosts.filter((rule) => rule.host === request.host);
      const rule = candidates.find((candidate) => candidate.scheme === 'https') ?? candidates[0];
      if (rule === undefined) return err(constraintViolation('Host is not allowed for this secret', { reason: 'host_not_allowed' }));
      const prepared = prepareRequest(
        {
          pool,
          secret: secret.name,
          method: request.method,
          host: rule.host,
          port: hostRulePort(rule),
          path: request.path,
          ...(request.query === undefined ? {} : { query: request.query }),
        },
        { pool, secret },
        { maxRequestBytes: options.maxRequestBytes },
      );
      if (!prepared.ok) return prepared;
      const call = await egress.send(prepared.value.request, { secretId: secret.id });
      return call.outcome;
    },
  };
};
