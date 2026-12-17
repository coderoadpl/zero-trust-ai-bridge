import {
  otherV7SessionRole, sameV7SessionBinding, sameV7SessionDelivery, v7SessionLimits, v7SessionSignBytes, v7SessionTerminal,
  type V7SessionAck, type V7SessionAdmission, type V7SessionFrame, type V7SessionRole,
} from '../contract/v7-session.ts';
import { conflict, forbidden, notFound } from '../domain/errors.ts';
import { err, ok } from '../domain/result.ts';

type Entry = { frame: V7SessionFrame; bytes: number; digest: string; receipt?: V7SessionAck };
const newLane = () => ({ next: 1, pending: new Map<number, Entry>(), acked: new Map<number, V7SessionAck>() });
const newSession = (admission: V7SessionAdmission) => ({
  admission, closed: false, count: 0, bytes: 0, lanes: { agent: newLane(), executor: newLane() },
});
type Session = ReturnType<typeof newSession>;

const retire = (session: Session) => {
  session.closed = true;
  session.count = 0;
  session.bytes = 0;
  for (const lane of Object.values(session.lanes)) {
    lane.pending.clear();
    lane.acked.clear();
  }
  return ok(v7SessionTerminal);
};

export const createV7SessionQueue = (ports: {
  clock: () => number;
  digest: (bytes: Uint8Array) => string;
  delivery: () => string;
  verify: (spki: string, bytes: Uint8Array, signature: string) => boolean;
}) => {
  const sessions = new Map<string, Session>();
  let floor = 0;
  let stopped = false;
  const expire = () => {
    const now = ports.clock();
    if (!Number.isSafeInteger(now) || now < floor) {
      for (const session of sessions.values()) retire(session);
      return undefined;
    }
    floor = now;
    for (const [id, session] of sessions) if (session.admission.binding.expiresAt <= now) sessions.delete(id);
    return now;
  };
  const lookup = (id: string) => {
    expire();
    return sessions.get(id);
  };
  const admit = (admission: V7SessionAdmission) => {
    const now = expire();
    const { binding, credentials } = admission;
    if (stopped || now === undefined || binding.expiresAt <= now || binding.expiresAt - now > v7SessionLimits.ttlMs ||
      sessions.has(binding.session) || sessions.size >= v7SessionLimits.sessions) return false;
    const ids = new Set(binding.peers.map(([id]) => id));
    const tokens = new Set([credentials.agent.tokenDigest, credentials.executor.tokenDigest]);
    const counts = new Map<string, number>();
    for (const { admission: retained } of sessions.values()) {
      if (Object.values(retained.credentials).some(({ tokenDigest }) => tokens.has(tokenDigest))) return false;
      for (const [id] of retained.binding.peers) {
        if (!ids.has(id)) continue;
        const count = (counts.get(id) ?? 0) + 1;
        if (count >= v7SessionLimits.sessionsPerPeer) return false;
        counts.set(id, count);
      }
    }
    sessions.set(binding.session, newSession(admission));
    return true;
  };
  const send = (id: string, role: V7SessionRole, frame: V7SessionFrame, size: number) => {
    const session = lookup(id);
    if (!session) return err(notFound());
    if (session.closed) return ok(v7SessionTerminal);
    const { header, signature } = frame;
    if (header.direction !== role || !sameV7SessionBinding(session.admission.binding, header.binding)) return err(forbidden());
    const bytes = v7SessionSignBytes(frame);
    if (!ports.verify(session.admission.credentials[role].signerSpki, bytes, signature)) return err(forbidden());
    const digest = ports.digest(bytes);
    const { sequence } = header;
    const lane = session.lanes[role];
    const identity = { format: 7, session: id, direction: role, sequence, digest } as const;
    if (sequence < lane.next) {
      const prior = lane.pending.get(sequence) ?? lane.acked.get(sequence);
      return prior?.digest === digest ? ok({ ...identity, status: 'duplicate' as const }) : err(conflict());
    }
    if (sequence > lane.next || session.count === v7SessionLimits.frames || session.bytes + size > v7SessionLimits.frameBytes) return retire(session);
    lane.pending.set(sequence, { frame, digest, bytes: size });
    lane.next++;
    session.count++;
    session.bytes += size;
    return ok({ ...identity, status: 'queued' as const });
  };
  const poll = (id: string, role: V7SessionRole) => {
    const session = lookup(id);
    if (!session) return err(notFound());
    if (session.closed) return ok(v7SessionTerminal);
    const direction = otherV7SessionRole(role);
    const entry = session.lanes[direction].pending.values().next().value;
    if (!entry) return ok({ format: 7, status: 'empty' } as const);
    entry.receipt ??= { format: 7, session: id, direction, sequence: entry.frame.header.sequence, digest: entry.digest, delivery: ports.delivery() };
    return ok({ ...entry.receipt, frame: entry.frame, status: 'frame' as const });
  };
  const ack = (id: string, role: V7SessionRole, receipt: V7SessionAck) => {
    const session = lookup(id);
    if (!session) return err(notFound());
    if (session.closed) return ok(v7SessionTerminal);
    if (receipt.session !== id || receipt.direction !== otherV7SessionRole(role)) return err(forbidden());
    const lane = session.lanes[receipt.direction];
    const prior = lane.acked.get(receipt.sequence);
    const reply = () => ok({ ...receipt, status: 'acked' as const });
    if (prior) return sameV7SessionDelivery(prior, receipt) ? reply() : err(conflict());
    const entry = lane.pending.values().next().value;
    if (!entry?.receipt || !sameV7SessionDelivery(entry.receipt, receipt)) return err(conflict());
    lane.pending.delete(receipt.sequence);
    if (lane.acked.size === v7SessionLimits.frames) {
      const oldest = lane.acked.keys().next();
      if (!oldest.done) lane.acked.delete(oldest.value);
    }
    lane.acked.set(receipt.sequence, receipt);
    session.bytes -= entry.bytes;
    session.count--;
    return reply();
  };
  return {
    admit, send, poll, ack, expire,
    credentials: (id: string) => lookup(id)?.admission.credentials,
    hint: (id: string, role: V7SessionRole) => {
      const session = lookup(id);
      return session !== undefined && !session.closed && session.lanes[otherV7SessionRole(role)].pending.size > 0;
    },
    revoke: (id: string) => {
      const session = lookup(id);
      if (session) retire(session);
    },
    close: () => {
      stopped = true;
      sessions.clear();
    },
  };
};
