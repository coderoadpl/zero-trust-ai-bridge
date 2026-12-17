import { z } from 'zod';

import { fleetRelaySignatureSchema } from '../contract/v7-fleet-relay.ts';
import type { haFrameCodec} from '../contract/v7-ha-wss.ts';
import { haFrameLane, haIdSchema, haOps, haRequestSchema, type HaPayload } from '../contract/v7-ha-wss.ts';
import { v7SessionBindingSchema, v7SessionPeer } from '../contract/v7-session.ts';
import { v7CanonicalBytes, v7DigestSchema, v7Protocol } from '../contract/v7-wire.ts';

const enrollment = z.strictObject({ binding: v7SessionBindingSchema, principal: haIdSchema, contextKid: v7DigestSchema })
  .refine(({ binding, principal, contextKid }) => v7SessionPeer(binding, 'agent').id === principal && !binding.peers.some(([, signer, recipient]) =>
    signer === contextKid || recipient === contextKid));
const invocation = z.discriminatedUnion('action', [
  z.strictObject({ action: z.literal('poll') }),
  z.strictObject({ action: z.literal('send'), command: haIdSchema, subscription: haIdSchema.nullable(), request: haRequestSchema }),
]);
type Send = Extract<z.infer<typeof invocation>, { action: 'send' }>;

export const createHaReporter = (input: unknown, ports: {
  clock: () => number;
  nonce: () => string;
  current: (pin: z.infer<typeof enrollment>) => boolean;
  verifyContext: (kid: string, bytes: Uint8Array, proof: string) => boolean;
  codec: ReturnType<typeof haFrameCodec>;
  relay: Parameters<typeof haFrameLane>[2];
}) => {
  const pin = enrollment.parse(input);
  const { binding, contextKid } = pin;
  const lane = haFrameLane(binding, 'agent', ports.relay, ports.codec);
  const pending = new Map<string, Send>();
  const retired = new Set<string>();
  let watch: { id: string; command: string; sequence: number } | undefined;
  let closed = false;
  let active = false;
  let turn = 0;
  let floor = ports.clock();
  const stop = () => { closed = true; pending.clear(); retired.clear(); watch = undefined; };
  const current = () => {
    if (closed) return false;
    const now = ports.clock();
    if (now < floor || now >= binding.expiresAt || !Number.isSafeInteger(now) || !ports.current(pin)) stop();
    floor = now;
    return !closed;
  };
  const denied = { status: 'denied' } as const;
  const terminal = () => { stop(); return { status: 'resubscribe_required' } as const; };
  const empty = { status: 'empty' } as const;
  const receive = async () => {
    const polled = await lane.poll(current);
    if (polled.status === 'empty') return empty;
    if (polled.status !== 'message') return terminal();
    const { command, subscription, payload } = polled.message;
    if (payload.kind === 'request') return terminal();
    if (payload.kind === 'reply') {
      const sent = pending.get(command);
      if (!sent || sent.subscription !== subscription || (payload.result.ok && payload.result.projection.op !== sent.request.op)) return terminal();
      pending.delete(command);
      if (payload.result.ok && sent.request.op === haOps.watch && subscription !== null && watch?.command !== command)
        watch = { id: subscription, command, sequence: 0 };
    } else {
      if (subscription !== null && retired.has(subscription)) return empty;
      if (!watch || watch.id !== subscription || watch.command !== command || payload.sequence !== watch.sequence + 1 || payload.snapshot !== (watch.sequence === 0))
        return terminal();
      watch.sequence = payload.sequence;
    }
    return { status: 'message', command, subscription, payload } as const;
  };
  const send = async (call: Send) => {
    const { command, subscription, request } = call;
    const withSubscription = request.op === haOps.watch || request.op === haOps.unwatch;
    if (withSubscription !== (subscription !== null) || (request.op === haOps.watch && subscription !== null && retired.has(subscription)) ||
      pending.size >= 32 || pending.has(command)) return denied;
    if (request.op === haOps.unwatch && subscription !== null && watch?.id === subscription) {
      retired.add(subscription);
      watch = undefined;
    }
    const body: HaPayload = { kind: 'request', request };
    if (await lane.send(command, subscription, body, current) !== 'sent') return terminal();
    pending.set(command, call);
    return { status: 'sent' } as const;
  };
  return async (untrusted: unknown, prove: (challenge: Uint8Array, signal: AbortSignal) => Promise<unknown>) => {
    const call = invocation.safeParse(untrusted);
    if (!call.success || active || !current()) return denied;
    active = true;
    let admitted = false;
    const controller = new AbortController();
    const timeout = setTimeout(() => { controller.abort(); }, Math.min(5_000, binding.expiresAt - floor));
    try {
      const deadline = Math.min(floor + 5_000, binding.expiresAt);
      const challenge = v7CanonicalBytes([v7Protocol, 'ha-local-invocation.v1', pin, v7DigestSchema.parse(ports.nonce()), ++turn, deadline, call.data]);
      const expired = new Promise((resolve) => { controller.signal.addEventListener('abort', () => { resolve(undefined); }, { once: true }); });
      const proof = fleetRelaySignatureSchema.safeParse(await Promise.race([prove(challenge.slice(), controller.signal), expired]));
      if (!proof.success || !ports.verifyContext(contextKid, challenge, proof.data) || !current() || floor >= deadline) return denied;
      admitted = true;
      const output = call.data.action === 'poll' ? await receive() : await send(call.data);
      return current() ? output : terminal();
    } catch {
      return admitted ? terminal() : denied;
    } finally { clearTimeout(timeout); active = false; }
  };
};
