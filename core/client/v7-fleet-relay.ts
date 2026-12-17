import type { ZodType } from 'zod';

import {
  fleetRelayAckSchema, fleetRelayClientSchema, fleetRelayIdSchema, fleetRelayLimits, fleetRelayMediaType,
  fleetRelayPollSchema, fleetRelayProofSchema, fleetRelayRecordSchema, fleetRelaySignBytes, fleetRelaySignatureSchema,
  fleetRelayStatusSchema, fleetRelayTarget,
} from '../contract/v7-fleet-relay.ts';
import { HTTP_STATUS_BY_ERROR_CODE } from '../contract/http-status.ts';
import { readV7ObjectBody, v7RelayErrorSchema } from '../contract/v7-relay.ts';
import { v7SessionAckReplySchema, v7SessionAckSchema, v7SessionFrameSchema, v7SessionLimits,
  v7SessionPollSchema, v7SessionSendSchema } from '../contract/v7-session.ts';
import { parseV7Canonical, v7CanonicalBytes, v7DigestSchema } from '../contract/v7-wire.ts';
import { appError, internal, validation, type AppError } from '../domain/errors.ts';
import { err, type Result } from '../domain/result.ts';

export const createFleetRelayClient = (identity: { instance: string; tenant: string; principal: string }, ports: {
  clock: () => number;
  nonce: () => string;
  digest: (bytes: Uint8Array) => string;
  sign: (bytes: Uint8Array) => string | Promise<string>;
  request: (target: string, init: RequestInit) => Promise<Response>;
}) => {
  const { instance, tenant, principal } = fleetRelayClientSchema.parse(identity);
  const invoke = async <T>(route: Parameters<typeof fleetRelayTarget>[0], id: string, idSchema: ZodType<string>,
    method: 'GET' | 'POST', output: ZodType<T>, input?: { schema: ZodType; value: unknown }): Promise<Result<T, AppError>> => {
    if (!idSchema.safeParse(id).success) return err(validation('Invalid fleet relay target'));
    const target = fleetRelayTarget(route, id);
    const failure = () => err(internal('Invalid fleet relay response'));
    try {
      const checked = input?.schema.safeParse(input.value);
      if (checked?.success === false) return err(validation('Invalid fleet relay request'));
      const body = checked ? Uint8Array.from(v7CanonicalBytes(checked.data)) : new Uint8Array();
      const proof = fleetRelayProofSchema.parse({ tenant, principal, digest: ports.digest(body), nonce: ports.nonce(),
        expiresAt: ports.clock() + fleetRelayLimits.proofMs });
      const signature = fleetRelaySignatureSchema.parse(await ports.sign(fleetRelaySignBytes(instance, method, target, proof)));
      const headers = new Headers({
        'X-ZTAB-Tenant': tenant, 'X-ZTAB-Principal': principal, 'X-ZTAB-Nonce': proof.nonce,
        'X-ZTAB-Expires': String(proof.expiresAt), 'X-ZTAB-Digest': proof.digest, 'X-ZTAB-Signature': signature,
      });
      if (input) headers.set('Content-Type', fleetRelayMediaType);
      const signal = AbortSignal.timeout(fleetRelayLimits.ioMs);
      const response = await ports.request(target, { method, headers, redirect: 'error', signal, ...(input ? { body } : {}) });
      if (response.headers.get('Content-Type') !== fleetRelayMediaType) return failure();
      const bytes = await readV7ObjectBody(response.body, v7SessionLimits.wireBytes, signal);
      if (!bytes) return failure();
      if (response.status === 200) return parseV7Canonical(output, bytes, v7SessionLimits.wireBytes);
      const rejected = parseV7Canonical(v7RelayErrorSchema, bytes, v7SessionLimits.wireBytes);
      return rejected.ok && HTTP_STATUS_BY_ERROR_CODE[rejected.value.error] === response.status
        ? err(appError(rejected.value.error, 'Fleet relay refused the request')) : failure();
    } catch {
      return failure();
    }
  };
  return {
    send: (inbox: string, body: ReturnType<typeof fleetRelayRecordSchema.parse>) =>
      invoke('inbox', inbox, v7DigestSchema, 'POST', fleetRelayStatusSchema, { schema: fleetRelayRecordSchema, value: body }),
    poll: (inbox: string) => invoke('inbox', inbox, v7DigestSchema, 'GET', fleetRelayPollSchema),
    ack: (inbox: string, body: ReturnType<typeof fleetRelayAckSchema.parse>) =>
      invoke('inboxAck', inbox, v7DigestSchema, 'POST', fleetRelayStatusSchema, { schema: fleetRelayAckSchema, value: body }),
    sendFrame: (session: string, body: ReturnType<typeof v7SessionFrameSchema.parse>) =>
      invoke('frames', session, fleetRelayIdSchema, 'POST', v7SessionSendSchema, { schema: v7SessionFrameSchema, value: body }),
    pollFrame: (session: string) => invoke('frames', session, fleetRelayIdSchema, 'GET', v7SessionPollSchema),
    ackFrame: (session: string, body: ReturnType<typeof v7SessionAckSchema.parse>) =>
      invoke('framesAck', session, fleetRelayIdSchema, 'POST', v7SessionAckReplySchema, { schema: v7SessionAckSchema, value: body }),
  };
};
