import { v7InboxRule, v7MailboxLimits, type V7Inbox, type V7MailboxMetadata, type V7MailboxRole, type V7MailboxSnapshot,
  type V7MailRecord } from '../contract/v7-mailbox.ts';
import { conflict, credentialExpired, forbidden, notFound, queueFull, validation } from '../domain/errors.ts';
import { err, ok } from '../domain/result.ts';

type Entry = {
  metadata: V7MailboxMetadata;
  record: V7MailRecord | null;
  delivery: string | null;
};

export type V7MailboxPersistence = {
  snapshot: V7MailboxSnapshot | undefined;
  save: (snapshot: V7MailboxSnapshot) => void;
};

export const createV7Mailbox = (digest: (value: string) => string, clock: () => number, newDelivery: () => string,
  persistence?: V7MailboxPersistence) => {
  const inboxes = new Map<V7Inbox, Map<string, Entry>>();
  let count = 0;
  let total = 0;
  let floor = persistence?.snapshot?.at ?? 0;
  const validClock = (now: number) => Number.isSafeInteger(now) && now >= floor;
  const clockConflict = () => err(conflict('V7 mailbox clock would roll back'));
  const fits = (entries: Map<string, Entry> | undefined, bytes: number) => {
    let inboxBytes = 0;
    if (entries) for (const { metadata } of entries.values()) inboxBytes += metadata.bytes;
    return (entries?.size ?? 0) < v7MailboxLimits.inboxCount && count < v7MailboxLimits.instanceCount &&
      inboxBytes + bytes <= v7MailboxLimits.inboxBytes && total + bytes <= v7MailboxLimits.instanceBytes;
  };
  const add = (entry: Entry) => {
    const { inbox, id, bytes } = entry.metadata;
    const destination = inboxes.get(inbox) ?? new Map<string, Entry>();
    destination.set(id, entry);
    inboxes.set(inbox, destination);
    count++;
    total += bytes;
  };
  const persist = (at: number, changed?: V7MailboxMetadata) => {
    if (persistence) {
      const entries = [];
      for (const lane of inboxes.values()) for (const { metadata } of lane.values()) {
        if (metadata.deadline <= at) continue;
        if (metadata.id === changed?.id && metadata.inbox === changed.inbox) continue;
        entries.push(metadata);
      }
      if (changed) entries.push(changed);
      persistence.save({ format: 8, at, entries });
    }
    for (const [inbox, entries] of inboxes) {
      for (const [id, { metadata }] of entries) {
        if (at < metadata.deadline) continue;
        entries.delete(id);
        count--;
        total -= metadata.bytes;
      }
      if (entries.size === 0) inboxes.delete(inbox);
    }
    floor = at;
  };
  const restore = () => {
    const snapshot = persistence?.snapshot;
    if (!snapshot) return;
    const now = clock();
    if (!validClock(now)) throw new Error('V7 mailbox clock would roll back');
    let elapsed = false;
    for (const metadata of snapshot.entries) {
      if (metadata.deadline <= now) {
        elapsed = true;
        continue;
      }
      const lane = inboxes.get(metadata.inbox);
      if (lane?.has(metadata.id) || !fits(lane, metadata.bytes)) throw new Error('Invalid v7 mailbox usage');
      add({ metadata, record: null, delivery: metadata.acknowledgedDelivery });
    }
    if (elapsed) persist(now);
  };
  restore();
  const expire = (now = clock()) => {
    if (!validClock(now)) return false;
    for (const lane of inboxes.values()) for (const { metadata } of lane.values()) {
      if (metadata.deadline <= now) {
        persist(now);
        return true;
      }
    }
    return false;
  };
  const refuseExpired = (now: number) => {
    if (now > floor) persist(now);
    return err(credentialExpired());
  };
  return {
    expire,
    usage: () => ({ count, total }),
    send: (inbox: V7Inbox, role: V7MailboxRole, record: V7MailRecord, deadline?: number) => {
      const rule = v7InboxRule(inbox);
      if (rule.sender !== role || rule.kind !== record.kind) return err(forbidden());
      if (inbox === 'receipts' ? deadline === undefined || !Number.isSafeInteger(deadline) || deadline <= 0 : deadline !== undefined) {
        return err(validation('Invalid receipt dispatch deadline'));
      }
      let now = clock();
      if (!validClock(now)) return clockConflict();
      const cleaned = expire(now);
      const entries = inboxes.get(inbox);
      const prior = entries?.get(record.id);
      if (deadline !== undefined) {
        if (cleaned) now = clock();
        if (!validClock(now)) return clockConflict();
        if (Math.min(deadline, prior?.metadata.deadline ?? deadline) <= now) return refuseExpired(now);
      }
      const bytes = record.payload.length + 256;
      if (prior) {
        if (prior.metadata.digest !== digest(record.payload) || prior.metadata.bytes !== bytes) return err(conflict());
        if (prior.metadata.acknowledgedDelivery) return ok('acked' as const);
        prior.record ??= record;
        return ok('queued' as const);
      }
      if (!fits(entries, bytes)) return err(queueFull());
      const metadata = { inbox, id: record.id, digest: digest(record.payload), bytes, acknowledgedDelivery: null,
        deadline: Math.min(now + v7MailboxLimits.ttlMs, deadline ?? Number.MAX_SAFE_INTEGER) };
      persist(now, metadata);
      if (inbox === 'receipts') {
        const confirmed = clock();
        if (!validClock(confirmed)) {
          add({ metadata, record: null, delivery: null });
          return clockConflict();
        }
        if (confirmed >= metadata.deadline) return refuseExpired(confirmed);
      }
      add({ metadata, record, delivery: null });
      return ok('queued' as const);
    },
    poll: (inbox: V7Inbox, role: V7MailboxRole) => {
      if (v7InboxRule(inbox).receiver !== role) return err(forbidden());
      let now = clock();
      if (!validClock(now)) return clockConflict();
      while (expire(now) && inbox === 'receipts') {
        now = clock();
        if (!validClock(now)) return clockConflict();
      }
      const entries = inboxes.get(inbox);
      if (entries) for (const entry of entries.values()) {
        if (!entry.record) continue;
        entry.delivery ??= newDelivery();
        return ok({ record: entry.record, delivery: entry.delivery });
      }
      return ok({ record: null, delivery: null });
    },
    ack: (inbox: V7Inbox, role: V7MailboxRole, id: string, delivery: string) => {
      if (v7InboxRule(inbox).receiver !== role) return err(forbidden());
      const now = clock();
      if (!validClock(now)) return clockConflict();
      expire(now);
      const entry = inboxes.get(inbox)?.get(id);
      if (!entry || entry.delivery !== delivery) return err(notFound());
      if (entry.metadata.acknowledgedDelivery === null) {
        const metadata = { ...entry.metadata, acknowledgedDelivery: delivery };
        persist(now, metadata);
        entry.metadata = metadata;
        entry.record = null;
      }
      return ok('acked' as const);
    },
  };
};
