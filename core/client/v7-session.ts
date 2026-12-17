import { z } from 'zod';

import { HTTP_STATUS_BY_ERROR_CODE } from '../contract/http-status.ts';
import { readV7ObjectBody, v7RelayErrorSchema, v7RelayPeerSchema, v7RelayTokenSchema } from '../contract/v7-relay.ts';
import {
  otherV7SessionRole, sameV7SessionBinding, sameV7SessionDelivery, v7SessionAckReplySchema, v7SessionBindingSchema,
  v7SessionFrameSchema, v7SessionLimits, v7SessionMediaType, v7SessionMessageSchema, v7SessionPaths, v7SessionPeer, v7SessionPollSchema,
  v7SessionReceipt, v7SessionRoleSchema, v7SessionSealContext, v7SessionSealSchema, v7SessionSendSchema, v7SessionSignBytes, v7SessionTerminal,
  validV7SessionMessage, type V7SessionAck, type V7SessionBinding, type V7SessionHeader, type V7SessionMessage, type V7SessionSealed,
} from '../contract/v7-session.ts';
import { parseV7Canonical, v7CanonicalBytes } from '../contract/v7-wire.ts';
import { appError, conflict, forbidden, internal, validation, type AppError } from '../domain/errors.ts';
import { err, ok, type Result } from '../domain/result.ts';

const configSchema = z.strictObject({ relay: v7RelayPeerSchema, token: v7RelayTokenSchema, role: v7SessionRoleSchema, binding: v7SessionBindingSchema });
type PollStatus = z.infer<typeof v7SessionAckReplySchema> | { format: 7; status: 'empty' };
export type V7SessionTransport = (peer: Readonly<z.infer<typeof v7RelayPeerSchema>>, path: string, init: RequestInit) => Promise<Response>;
export type V7SessionCrypto = {
  digest: (bytes: Uint8Array) => string;
  sign: (kid: string, bytes: Uint8Array) => Promise<string>;
  verify: (kid: string, bytes: Uint8Array, signature: string) => Promise<boolean>;
  seal: (context: ReturnType<typeof v7SessionSealContext>, plaintext: Uint8Array) => Promise<Omit<V7SessionSealed, 'format' | 'header'>>;
  open: (context: ReturnType<typeof v7SessionSealContext>, frame: V7SessionSealed) => Promise<Uint8Array | undefined>;
};

export const createV7SessionClient = (input: unknown, ports: {
  transport: V7SessionTransport; crypto: V7SessionCrypto; clock: () => number; isCurrent: (binding: V7SessionBinding) => boolean;
}) => {
  const parsed = configSchema.safeParse(input);
  if (!parsed.success) return err(validation('Invalid v7 session configuration'));
  const { relay, token, binding, role } = parsed.data;
  const crypto = ports.crypto;
  const remote = otherV7SessionRole(role);
  let floor = 0;
  let closed = false;
  let sending = false;
  let polling = false;
  let sequence = 1;
  let received = 0;
  let consumed: V7SessionAck | undefined;
  let unconfirmedAck: V7SessionAck | undefined;
  let pending: { logical: string; digest: string; frame: Uint8Array } | undefined;
  const terminal = () => {
    closed = true;
    pending = undefined;
    consumed = undefined;
    unconfirmedAck = undefined;
    return ok(v7SessionTerminal);
  };
  const current = () => {
    if (closed) return false;
    const now = ports.clock();
    if (!Number.isSafeInteger(now) || now < floor || now >= binding.expiresAt || !ports.isCurrent(binding)) {
      terminal();
      return false;
    }
    floor = now;
    return true;
  };
  const exchange = async <T>(route: string, schema: z.ZodType<T>, body?: Uint8Array): Promise<Result<T, AppError>> => {
    const path = route.replace(':session', binding.session);
    const signal = AbortSignal.timeout(v7SessionLimits.requestMs);
    const headers = new Headers({ Authorization: `Bearer ${token}`, Accept: v7SessionMediaType });
    if (body !== undefined) headers.set('Content-Type', v7SessionMediaType);
    try {
      const response = await ports.transport(relay, path, { method: body === undefined ? 'GET' : 'POST', headers, redirect: 'error', signal,
        ...(body === undefined ? {} : { body: Uint8Array.from(body) }) });
      if (response.redirected || (response.url !== '' && response.url !== `${relay.origin}${path}`) ||
        response.headers.get('content-type') !== v7SessionMediaType || response.headers.has('content-encoding')) {
        await response.body?.cancel();
        return err(internal('Invalid v7 session response'));
      }
      const bytes = await readV7ObjectBody(response.body, v7SessionLimits.wireBytes, signal);
      if (!bytes) return err(internal('Invalid v7 session response'));
      if (response.status === 200) return parseV7Canonical(schema, bytes, v7SessionLimits.wireBytes);
      const refusal = parseV7Canonical(v7RelayErrorSchema, bytes, v7SessionLimits.wireBytes);
      if (refusal.ok && HTTP_STATUS_BY_ERROR_CODE[refusal.value.error] === response.status) {
        return err(appError(refusal.value.error, 'V7 relay refused the session request'));
      }
    } catch {
      return err(internal('V7 session unavailable'));
    }
    return err(internal('Invalid v7 session response'));
  };
  const unavailable = (error: AppError) => error.code === 'not_found' ? terminal() : err(error);
  const send = async (input: V7SessionMessage) => {
    if (!current()) return terminal();
    if (sending) return err(conflict('V7 session send in progress'));
    const candidate = v7SessionMessageSchema.safeParse(input);
    if (!candidate.success || !validV7SessionMessage(role, candidate.data)) return err(validation('Invalid v7 session message'));
    sending = true;
    try {
      const payload = v7CanonicalBytes(candidate.data);
      const logical = crypto.digest(payload);
      if (pending && pending.logical !== logical) return err(conflict('V7 session has an unconfirmed send'));
      if (!pending) {
        const { command, subscription } = candidate.data;
        const header = { binding, command, subscription, direction: role, sequence };
        const envelope = await crypto.seal(v7SessionSealContext(header), payload);
        if (!current()) return terminal();
        const sealed = v7SessionSealSchema.safeParse(envelope);
        if (!sealed.success) return err(internal('Invalid v7 session envelope'));
        const body = { format: 7, header, ...sealed.data } as const;
        const signature = await crypto.sign(v7SessionPeer(binding, role).signingKid, v7SessionSignBytes(body));
        if (!current()) return terminal();
        const signed = v7SessionFrameSchema.safeParse({ ...body, signature });
        if (!signed.success) return err(internal('Invalid v7 session envelope'));
        pending = { logical, frame: v7CanonicalBytes(signed.data), digest: crypto.digest(v7SessionSignBytes(signed.data)) };
      }
      const attempt = pending;
      const result = await exchange(v7SessionPaths.frames, v7SessionSendSchema, attempt.frame);
      if (!current()) return terminal();
      if (!result.ok) return unavailable(result.error);
      if (result.value.status === 'resubscribe_required') return terminal();
      if (result.value.session !== binding.session || result.value.direction !== role || result.value.sequence !== sequence ||
        result.value.digest !== attempt.digest) return err(conflict('V7 session send response mismatch'));
      sequence++;
      pending = undefined;
      return result;
    } catch {
      return err(internal('V7 session seal failed'));
    } finally {
      sending = false;
    }
  };
  const acknowledge = async (receipt: V7SessionAck) => {
    const result = await exchange(v7SessionPaths.ack, v7SessionAckReplySchema, v7CanonicalBytes(receipt));
    if (!current()) return terminal();
    if (!result.ok) return unavailable(result.error);
    if (result.value.status === 'resubscribe_required') return terminal();
    if (!sameV7SessionDelivery(receipt, result.value)) return err(conflict('V7 session ACK response mismatch'));
    unconfirmedAck = undefined;
    return result;
  };
  const poll = async (consume: (message: V7SessionMessage, header: V7SessionHeader) => boolean): Promise<Result<PollStatus, AppError>> => {
    if (!current()) return terminal();
    if (polling) return err(conflict('V7 session poll in progress'));
    polling = true;
    try {
      if (unconfirmedAck) return await acknowledge(unconfirmedAck);
      const result = await exchange(v7SessionPaths.frames, v7SessionPollSchema);
      if (!current()) return terminal();
      if (!result.ok) return unavailable(result.error);
      if (result.value.status === 'resubscribe_required') return terminal();
      if (result.value.status === 'empty') return ok(result.value);
      const { frame } = result.value;
      const delivery = v7SessionReceipt(result.value);
      const { header } = frame;
      if (delivery.session !== binding.session || delivery.direction !== remote || header.direction !== remote ||
        delivery.sequence !== header.sequence || !sameV7SessionBinding(binding, header.binding)) return err(forbidden());
      const bytes = v7SessionSignBytes(frame);
      if (delivery.digest !== crypto.digest(bytes) || !await crypto.verify(v7SessionPeer(binding, remote).signingKid, bytes, frame.signature)) return err(forbidden());
      if (!current()) return terminal();
      if (consumed && sameV7SessionDelivery(consumed, delivery)) {
        unconfirmedAck = delivery;
        return await acknowledge(delivery);
      }
      if (delivery.sequence !== received + 1) return terminal();
      const plaintext = await crypto.open(v7SessionSealContext(header), frame);
      if (!current()) return terminal();
      if (!plaintext) return err(forbidden());
      const message = parseV7Canonical(v7SessionMessageSchema, plaintext, v7SessionLimits.frameBytes);
      if (!message.ok || !validV7SessionMessage(remote, message.value) || message.value.command !== header.command ||
        message.value.subscription !== header.subscription || !consume(message.value, header)) return err(forbidden());
      if (!current()) return terminal();
      received = delivery.sequence;
      consumed = delivery;
      unconfirmedAck = consumed;
      return await acknowledge(consumed);
    } catch {
      return err(internal('V7 session receive failed'));
    } finally {
      polling = false;
    }
  };
  return ok({ send, poll });
};
