import {
  fleetRelayDirection, fleetRelayEntryKey, fleetRelayIdentity, fleetRelayLimits, fleetRelayWithinLimits,
  type FleetRelayEntry, type FleetRelayPin, type FleetRelaySnapshot,
  type fleetRelayAckSchema, type fleetRelayPollSchema, type fleetRelayRecordSchema,
} from '../contract/v7-fleet-relay.ts';
import { v7SessionBindingSchema, v7SessionPeer, type V7SessionBinding } from '../contract/v7-session.ts';
import { conflict, forbidden, notFound, queueFull, unauthorized, type AppError } from '../domain/errors.ts';
import { err, ok, type Result } from '../domain/result.ts';

import { createV7SessionQueue } from './v7-session.ts';

export type FleetRelayPersistence = {
  snapshot: FleetRelaySnapshot;
  save: (previous: FleetRelaySnapshot, next: FleetRelaySnapshot) => Promise<void>;
};
type Live = { ciphertext: string; lease: string | null };
type Mail = { snapshot: FleetRelaySnapshot; live: Map<string, Live> };
type RecordBody = ReturnType<typeof fleetRelayRecordSchema.parse>;
type Ack = ReturnType<typeof fleetRelayAckSchema.parse>;
type Identity = Pick<FleetRelayPin, 'tenant' | 'principal'>;
const status = (id: string, state: 'queued' | 'acked') => ok({ format: 7 as const, id, status: state });
const roles = ['agent', 'executor'] as const;

export const createFleetRelay = (pins: FleetRelayPin[], instance: string, persistence: FleetRelayPersistence, ports: {
  clock: () => number;
  digest: (bytes: Uint8Array) => string;
  opaque: () => string;
  verify: (spki: string, bytes: Uint8Array, signature: string) => boolean;
  signerKid: (spki: string) => string;
}) => {
  let snapshot = persistence.snapshot;
  let live = new Map<string, Live>();
  let tail = Promise.resolve();
  let floor = snapshot.at;
  let closed = false;
  const active = new Map(pins.map((pin) => [fleetRelayIdentity(pin), pin]));
  for (const prior of snapshot.revoked) active.delete(fleetRelayIdentity(prior));
  const pin = (identity: Identity) => closed ? undefined : active.get(fleetRelayIdentity(identity));
  const now = () => {
    const time = ports.clock();
    if (!Number.isSafeInteger(time) || time < floor || time > Number.MAX_SAFE_INTEGER - fleetRelayLimits.ttlMs) return undefined;
    floor = time;
    return time;
  };
  const sessions = new Map<string, V7SessionBinding>();
  const queue = createV7SessionQueue({ ...ports, clock: () => now() ?? NaN, delivery: ports.opaque });
  const schedule = <T>(run: () => Promise<T>) => {
    const result = tail.then(run);
    tail = result.then(() => undefined, () => undefined);
    return result;
  };
  const destination = (sender: FleetRelayPin, inbox: string, record: Pick<FleetRelayEntry, 'recipient' | 'kind'>) => {
    const recipient = pin({ tenant: sender.tenant, principal: record.recipient });
    const [from, to] = fleetRelayDirection[record.kind];
    if (sender.role !== from || recipient?.role !== to || recipient.inbox !== inbox ||
      !sender.sends.some((rule) => rule.recipient === recipient.principal && rule.kinds.includes(record.kind))) return undefined;
    return recipient;
  };
  const retain = (entry: FleetRelayEntry, time: number) => {
    if (entry.expiresAt <= time) return false;
    if (entry.ack !== null) return true;
    const sender = pin({ tenant: entry.tenant, principal: entry.sender });
    return sender !== undefined && destination(sender, entry.inbox, entry) !== undefined;
  };
  const transact = <T>(operation: (mail: Mail, time: number) => Result<T, AppError>, revoking = false) => schedule(async () => {
    const time = now() ?? (revoking ? floor : undefined);
    if (closed) return err(unauthorized());
    if (time === undefined) return err(conflict());
    const entries = snapshot.entries.filter((entry) => retain(entry, time));
    const candidate = { snapshot: { ...snapshot, at: time, entries, revoked: [...snapshot.revoked] }, live: new Map(live) };
    for (const entry of snapshot.entries) if (!entries.includes(entry)) candidate.live.delete(fleetRelayEntryKey(entry));
    const result = operation(candidate, time);
    const next = candidate.snapshot;
    if (next.revoked.length !== snapshot.revoked.length || next.entries.length !== snapshot.entries.length ||
      next.entries.some((entry, index) => entry !== snapshot.entries[index])) {
      try {
        await persistence.save(snapshot, next);
      } catch (error) {
        closed = true;
        queue.close();
        throw error;
      }
      snapshot = next;
    }
    live = candidate.live;
    return result;
  });
  const mailbox = <T>(current: () => boolean, operation: (mail: Mail, time: number) => Result<T, AppError>) =>
    transact((mail, time) => current() ? operation(mail, time) : err(unauthorized()));
  const send = (sender: FleetRelayPin, inbox: string, record: RecordBody, current: () => boolean) => mailbox(current, (mail, time) => {
    const recipient = destination(sender, inbox, record);
    if (!recipient) return err(forbidden());
    const digest = ports.digest(new TextEncoder().encode(record.ciphertext));
    const entry = { tenant: sender.tenant, sender: sender.principal, inbox, id: record.id,
      recipient: recipient.principal, kind: record.kind, digest, bytes: record.ciphertext.length, expiresAt: time + fleetRelayLimits.ttlMs, ack: null };
    const key = fleetRelayEntryKey(entry);
    const prior = mail.snapshot.entries.find((candidate) => fleetRelayEntryKey(candidate) === key);
    if (prior) {
      if (prior.recipient !== entry.recipient || prior.digest !== digest || prior.kind !== entry.kind) return err(conflict());
      if (prior.ack !== null) return status(record.id, 'acked');
    } else {
      const entries = [...mail.snapshot.entries, entry];
      if (!fleetRelayWithinLimits(entries)) return err(queueFull());
      mail.snapshot.entries = entries;
    }
    if (!mail.live.has(key)) mail.live.set(key, { ciphertext: record.ciphertext, lease: null });
    return status(record.id, 'queued');
  });
  const addressedTo = (entry: FleetRelayEntry, recipient: FleetRelayPin) =>
    entry.tenant === recipient.tenant && entry.inbox === recipient.inbox && entry.recipient === recipient.principal;
  const poll = (recipient: FleetRelayPin, inbox: string, current: () => boolean) => mailbox<ReturnType<typeof fleetRelayPollSchema.parse>>(current, (mail) => {
    if (recipient.inbox !== inbox) return err(forbidden());
    for (const entry of mail.snapshot.entries) {
      if (!addressedTo(entry, recipient)) continue;
      const key = fleetRelayEntryKey(entry);
      const delivery = mail.live.get(key);
      if (!delivery) continue;
      const lease = delivery.lease ?? ports.opaque();
      mail.live.set(key, { ...delivery, lease });
      return ok({ format: 7, status: 'record', sender: entry.sender, lease,
        record: { format: 7, id: entry.id, recipient: entry.recipient, kind: entry.kind, ciphertext: delivery.ciphertext } } as const);
    }
    return ok({ format: 7, status: 'empty' } as const);
  });
  const ack = (recipient: FleetRelayPin, inbox: string, receipt: Ack, current: () => boolean) => mailbox(current, (mail) => {
    if (recipient.inbox !== inbox) return err(forbidden());
    const key = fleetRelayEntryKey({ tenant: recipient.tenant, inbox, ...receipt });
    const entry = mail.snapshot.entries.find((candidate) => fleetRelayEntryKey(candidate) === key);
    if (!entry || !addressedTo(entry, recipient) || receipt.lease !== (entry.ack ?? mail.live.get(key)?.lease)) return err(notFound());
    if (entry.ack === null) {
      mail.snapshot.entries = mail.snapshot.entries.map((candidate) => candidate === entry ? { ...candidate, ack: receipt.lease } : candidate);
      mail.live.delete(key);
    }
    return status(entry.id, 'acked');
  });
  const expireSessions = () => {
    const time = queue.expire();
    for (const [id, binding] of sessions) if (time !== undefined && binding.expiresAt <= time) sessions.delete(id);
  };
  return {
    pin, now, send, poll, ack,
    admitSession: (candidate: unknown) => {
      const parsed = v7SessionBindingSchema.safeParse(candidate);
      if (closed || !parsed.success || parsed.data.relayInstance !== instance) return false;
      const binding = parsed.data;
      const credential = (role: typeof roles[number]) => {
        const peer = v7SessionPeer(binding, role);
        const enrolled = pin({ tenant: binding.tenant, principal: peer.id });
        if (enrolled?.role !== role || enrolled.recipientKid !== peer.recipientKid || ports.signerKid(enrolled.signerSpki) !== peer.signingKid) return undefined;
        return { signerSpki: enrolled.signerSpki, tokenDigest: ports.opaque() };
      };
      expireSessions();
      const agent = credential('agent');
      const executor = credential('executor');
      if (!agent || !executor || !queue.admit({ binding, credentials: { agent, executor } })) return false;
      sessions.set(binding.session, binding);
      return true;
    },
    session: (caller: FleetRelayPin, id: string, operation: (access: typeof queue, role: typeof roles[number]) => Result<unknown, AppError>) => {
      expireSessions();
      const binding = sessions.get(id);
      const role = caller.role;
      if (!binding || binding.tenant !== caller.tenant || role === 'owner' || v7SessionPeer(binding, role).id !== caller.principal) return err(forbidden());
      return operation(queue, role);
    },
    expire: () => {
      expireSessions();
      return transact(() => ok(undefined));
    },
    revoke: (identity: Identity) => {
      const enrolled = pin(identity);
      if (!enrolled) return Promise.resolve(err(notFound()));
      const { tenant, principal } = enrolled;
      active.delete(fleetRelayIdentity(enrolled));
      for (const [id, binding] of sessions) {
        if (binding.tenant === tenant && roles.some((role) => v7SessionPeer(binding, role).id === principal)) queue.revoke(id);
      }
      return transact(({ snapshot }) => {
        snapshot.revoked.push({ tenant, principal });
        return ok(undefined);
      }, true);
    },
    close: async () => {
      await tail;
      closed = true;
      queue.close();
      sessions.clear();
      live.clear();
    },
  };
};
