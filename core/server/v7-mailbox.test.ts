import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { v7InboxRule, v7InboxSchema, v7MailboxLimits, v7MailboxSnapshotSchema, type V7Inbox, type V7MailboxMetadata,
  type V7MailboxSnapshot } from '../contract/v7-mailbox.ts';
import { createV7Mailbox } from './v7-mailbox.ts';

const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
const mail = (inbox: V7Inbox, id: number, bytes = 1) => ({
  format: 7 as const, id: digest(`${id}`), kind: v7InboxRule(inbox).kind, payload: Buffer.alloc(bytes, id).toString('base64url'),
});
const fixture = () => {
  let now = 0;
  let hashed = 0;
  let delivered = 0;
  const box = createV7Mailbox((value) => { hashed++; return digest(value); }, () => now, () => digest(`delivery-${++delivered}`));
  return { box, clock: (value: number) => { now = value; }, hashed: () => hashed };
};

describe('v7 mailbox', () => {
  it('refuses every operation on a clock that falls behind the floor, also right after an expiry pass', () => {
    const times: number[] = [];
    let fallback = 0;
    const box = createV7Mailbox(digest, () => times.shift() ?? fallback, () => digest('delivery'));
    const rollback = { ok: false, error: { code: 'conflict', message: 'V7 mailbox clock would roll back' } };
    times.push(1, 1);
    expect(box.send('receipts', 'executor', mail('receipts', 1), 100)).toEqual({ ok: true, value: 'queued' });
    times.push(150, 120);
    expect(box.send('receipts', 'executor', mail('receipts', 2), 1000)).toEqual(rollback);
    fallback = 100;
    expect(box.expire()).toBe(false);
    expect(box.poll('receipts', 'agent')).toEqual(rollback);
    expect(box.ack('receipts', 'agent', mail('receipts', 1).id, digest('delivery'))).toEqual(rollback);
    times.push(150, 150);
    expect(box.send('receipts', 'executor', mail('receipts', 3), 1000)).toEqual({ ok: true, value: 'queued' });
    times.push(1000, 999);
    expect(box.poll('receipts', 'agent')).toEqual(rollback);
  });

  it('scopes sends, polls and ACKs; retains charged dedup state after ACK', () => {
    const { box } = fixture();
    const record = mail('intents', 1);
    expect(box.send('intents', 'owner', record)).toMatchObject({ error: { code: 'forbidden' } });
    expect(box.send('intents', 'agent', mail('decisions', 1))).toMatchObject({ error: { code: 'forbidden' } });
    expect(box.send('intents', 'agent', record)).toEqual({ ok: true, value: 'queued' });
    expect(box.ack('intents', 'executor', record.id, digest('delivery-1'))).toMatchObject({ error: { code: 'not_found' } });
    expect(box.poll('intents', 'owner')).toMatchObject({ error: { code: 'forbidden' } });
    expect(box.poll('intents', 'executor')).toEqual({ ok: true, value: { record, delivery: digest('delivery-1') } });
    expect(box.poll('intents', 'executor')).toEqual({ ok: true, value: { record, delivery: digest('delivery-1') } });
    expect(box.ack('intents', 'agent', record.id, digest('delivery-1'))).toMatchObject({ error: { code: 'forbidden' } });
    const before = box.usage();
    expect(box.ack('intents', 'executor', record.id, digest('delivery-1'))).toEqual({ ok: true, value: 'acked' });
    expect(box.poll('intents', 'executor')).toEqual({ ok: true, value: { record: null, delivery: null } });
    expect(box.send('intents', 'agent', record)).toEqual({ ok: true, value: 'acked' });
    expect(box.send('intents', 'agent', { ...record, payload: 'AA' })).toMatchObject({ error: { code: 'conflict' } });
    expect(box.usage()).toEqual(before);
  });

  it('caps an inbox for a prolonged offline executor without reserving space on refusal', () => {
    const { box, clock, hashed } = fixture();
    for (let id = 0; id < v7MailboxLimits.inboxCount; id++) expect(box.send('intents', 'agent', mail('intents', id)).ok).toBe(true);
    const before = box.usage();
    const pending = mail('intents', 999);
    clock(v7MailboxLimits.ttlMs - 1);
    for (let retry = 0; retry < 100; retry++) {
      expect(box.send('intents', 'agent', pending)).toMatchObject({ error: { code: 'queue_full' } });
    }
    expect(box.usage()).toEqual(before);
    expect(hashed()).toBe(v7MailboxLimits.inboxCount);
    expect(box.send('intents', 'agent', mail('intents', 0))).toEqual({ ok: true, value: 'queued' });
    clock(v7MailboxLimits.ttlMs);
    box.expire();
    expect(box.usage()).toEqual({ count: 0, total: 0 });
    expect(box.send('intents', 'agent', pending).ok).toBe(true);
  });

  it('cannot ACK a newly delivered record using an ACK from an expired slot', () => {
    const { box, clock } = fixture();
    const record = mail('intents', 1);
    expect(box.send('intents', 'agent', record).ok).toBe(true);
    expect(box.poll('intents', 'executor')).toMatchObject({ value: { delivery: digest('delivery-1') } });
    clock(v7MailboxLimits.ttlMs);
    box.expire();
    const replacement = { ...record, payload: 'AA' };
    expect(box.send('intents', 'agent', replacement).ok).toBe(true);
    expect(box.poll('intents', 'executor')).toMatchObject({ value: { delivery: digest('delivery-2') } });
    expect(box.ack('intents', 'executor', record.id, digest('delivery-1'))).toMatchObject({ error: { code: 'not_found' } });
    expect(box.poll('intents', 'executor')).toMatchObject({ value: { record: replacement } });
  });

  it('does not confirm or apply sends and acknowledgements when metadata persistence fails', () => {
    let failing = true;
    const box = createV7Mailbox(digest, () => 10_000, () => digest('delivery'), {
      snapshot: undefined,
      save: () => { if (failing) throw new Error('persistence failed'); },
    });
    const record = mail('intents', 1);
    expect(() => box.send('intents', 'agent', record)).toThrow('persistence failed');
    expect(box.usage()).toEqual({ count: 0, total: 0 });
    expect(box.poll('intents', 'executor')).toMatchObject({ value: { record: null } });
    failing = false;
    expect(box.send('intents', 'agent', record)).toMatchObject({ value: 'queued' });
    expect(box.poll('intents', 'executor')).toMatchObject({ value: { delivery: digest('delivery') } });
    failing = true;
    expect(() => box.ack('intents', 'executor', record.id, digest('delivery'))).toThrow('persistence failed');
    expect(box.poll('intents', 'executor')).toMatchObject({ value: { record } });
    expect(box.send('intents', 'agent', record)).toMatchObject({ value: 'queued' });
  });

  it('refuses rollback and invalid active snapshot accounting, but skips elapsed entries', () => {
    const at = 9000;
    const entry: V7MailboxMetadata = { inbox: 'intents', id: digest('id'), digest: digest('payload'), deadline: at + 100,
      bytes: 258, acknowledgedDelivery: null };
    const restore = (now: number, entries: V7MailboxMetadata[]) => createV7Mailbox(digest, () => now, () => digest('delivery'), {
      snapshot: { format: 8, at, entries }, save: () => undefined,
    });
    expect(() => restore(at - 1, [entry])).toThrow('clock would roll back');
    expect(() => restore(at, [entry, entry])).toThrow('Invalid v7 mailbox usage');
    expect(() => restore(at, Array.from({ length: 5 }, (_, i) => ({ ...entry, id: digest(String(i)), bytes: 54_000 }))))
      .toThrow('Invalid v7 mailbox usage');
    expect(restore(entry.deadline, [entry]).usage()).toEqual({ count: 0, total: 0 });
  });

  it('requires a receipt cutoff and never extends the original TTL on retransmission', () => {
    const { box, clock } = fixture();
    const receipt = mail('receipts', 1);
    const ttl = v7MailboxLimits.ttlMs;
    expect(box.send('receipts', 'executor', receipt)).toMatchObject({ error: { code: 'validation' } });
    expect(box.send('receipts', 'executor', receipt, 2 * ttl)).toMatchObject({ value: 'queued' });
    clock(ttl - 1);
    expect(box.send('receipts', 'executor', receipt, 3 * ttl)).toMatchObject({ value: 'queued' });
    expect(box.poll('receipts', 'agent')).toMatchObject({ value: { record: receipt } });
    clock(ttl);
    expect(box.poll('receipts', 'agent')).toMatchObject({ value: { record: null } });
    expect(box.send('receipts', 'executor', receipt, ttl)).toMatchObject({ error: { code: 'credential_expired' } });
  });

  it.each(['live', 'restarted'] as const)('preserves a refused receipt deadline on a %s relay', (mode) => {
    const deadline = 10_000;
    let now = deadline;
    let snapshot: V7MailboxSnapshot | undefined;
    const boot = () => createV7Mailbox(digest, () => now, () => digest('delivery'), {
      snapshot, save: (value) => { snapshot = value; },
    });
    let box = boot();
    const receipt = mail('receipts', 1);
    expect(box.send('receipts', 'executor', receipt, deadline)).toMatchObject({ error: { code: 'credential_expired' } });
    if (mode === 'restarted') box = boot();
    now = deadline - 1;
    expect(box.send('receipts', 'executor', receipt, deadline)).toMatchObject({ error: { code: 'conflict' } });
    expect(snapshot).toEqual({ format: 8, at: deadline, entries: [] });
    expect(boot).toThrow('clock would roll back');
    now = deadline;
    expect(box.poll('receipts', 'agent')).toEqual({ ok: true, value: { record: null, delivery: null } });
    expect(box.send('receipts', 'executor', receipt, deadline)).toMatchObject({ error: { code: 'credential_expired' } });
    expect(snapshot).toEqual({ format: 8, at: deadline, entries: [] });
  });

  it.each(['before', 'at', 'invalid', 'failed'] as const)('confirms receipt admission after the metadata write: %s', (completion) => {
    const cutoff = 100;
    const receipt = mail('receipts', 1);
    let now = cutoff - 1;
    let snapshot: V7MailboxSnapshot | undefined;
    const unavailable = new Error('injected mailbox save failure');
    const boot = () => createV7Mailbox(digest, () => now, () => digest('delivery'), {
      snapshot, save: (next) => {
        if (next.entries.length !== 0) {
          if (completion === 'failed') throw unavailable;
          if (completion === 'at') now = cutoff;
          if (completion === 'invalid') now = Number.NaN;
        }
        snapshot = v7MailboxSnapshotSchema.parse(next);
      },
    });
    const box = boot();
    const send = () => box.send('receipts', 'executor', receipt, cutoff);
    if (completion === 'failed') {
      expect(send).toThrow(unavailable);
      expect(snapshot).toBeUndefined();
    } else if (completion === 'before') {
      expect(send()).toEqual({ ok: true, value: 'queued' });
      expect(box.poll('receipts', 'agent')).toMatchObject({ value: { record: receipt } });
      return;
    } else if (completion === 'invalid') {
      expect(send()).toMatchObject({ error: { code: 'conflict' } });
      expect(snapshot?.entries[0]?.deadline).toBe(cutoff);
      now = cutoff - 1;
    } else {
      expect(send()).toMatchObject({ error: { code: 'credential_expired' } });
      expect(snapshot).toEqual({ format: 8, at: cutoff, entries: [] });
      now = cutoff - 1;
      expect(boot).toThrow('clock would roll back');
      now = cutoff;
      expect(boot().poll('receipts', 'agent')).toMatchObject({ value: { record: null } });
    }
    expect(box.poll('receipts', 'agent')).toMatchObject({ value: { record: null } });
  });

  it('keeps the first deduplication deadline after ACK and restart without rewriting metadata', () => {
    const receipt = mail('receipts', 1);
    const delivery = digest('delivery');
    const cutoff = 100;
    const shorter = cutoff - 10;
    let now = 1;
    let snapshot: V7MailboxSnapshot | undefined;
    let writes = 0;
    const boot = () => createV7Mailbox(digest, () => now, () => delivery, {
      snapshot, save: (next) => { snapshot = v7MailboxSnapshotSchema.parse(next); writes++; },
    });
    const first = boot();
    expect(first.send('receipts', 'executor', receipt, cutoff)).toMatchObject({ value: 'queued' });
    expect(first.poll('receipts', 'agent')).toMatchObject({ value: { record: receipt, delivery } });
    expect(first.ack('receipts', 'agent', receipt.id, delivery)).toMatchObject({ value: 'acked' });
    expect(first.send('receipts', 'executor', receipt, shorter)).toMatchObject({ value: 'acked' });
    now = shorter + 1;
    const restarted = boot();
    expect(restarted.send('receipts', 'executor', receipt, cutoff)).toMatchObject({ value: 'acked' });
    expect(restarted.send('receipts', 'executor', { ...receipt, payload: 'AA' }, cutoff)).toMatchObject({ error: { code: 'conflict' } });
    expect(restarted.send('receipts', 'executor', receipt, cutoff + 10)).toMatchObject({ value: 'acked' });
    expect(restarted.poll('receipts', 'agent')).toMatchObject({ value: { record: null } });
    expect(writes).toBe(2);
    now = cutoff;
    expect(restarted.send('receipts', 'executor', receipt, cutoff + 10)).toMatchObject({ value: 'queued' });
  });

  it('makes an expiry observed on restore durable across a second restart with a rolled-back clock', () => {
    const receipt = mail('receipts', 1);
    const delivery = digest('delivery');
    const cutoff = 100;
    let now = 1;
    let snapshot: V7MailboxSnapshot | undefined;
    const boot = () => createV7Mailbox(digest, () => now, () => delivery, {
      snapshot, save: (next) => { snapshot = v7MailboxSnapshotSchema.parse(next); },
    });
    const first = boot();
    expect(first.send('receipts', 'executor', receipt, cutoff)).toMatchObject({ value: 'queued' });
    expect(first.poll('receipts', 'agent')).toMatchObject({ value: { record: receipt, delivery } });
    expect(first.ack('receipts', 'agent', receipt.id, delivery)).toMatchObject({ value: 'acked' });
    now = cutoff;
    expect(boot().usage()).toEqual({ count: 0, total: 0 });
    expect(snapshot).toEqual({ format: 8, at: cutoff, entries: [] });
    now = cutoff - 1;
    expect(() => boot()).toThrow('clock would roll back');
  });

  it('keeps the original deadline for an unacknowledged receipt across shorter retries and restarts', () => {
    const receipt = mail('receipts', 1);
    const delivery = digest('delivery');
    let now = 1;
    let snapshot: V7MailboxSnapshot | undefined;
    const boot = () => createV7Mailbox(digest, () => now, () => delivery, {
      snapshot, save: (next) => { snapshot = v7MailboxSnapshotSchema.parse(next); },
    });
    expect(boot().send('receipts', 'executor', receipt, 100)).toMatchObject({ value: 'queued' });
    expect(boot().send('receipts', 'executor', receipt, 80)).toMatchObject({ value: 'queued' });
    now = 90;
    const restarted = boot();
    expect(restarted.send('receipts', 'executor', receipt, 100)).toMatchObject({ value: 'queued' });
    expect(restarted.poll('receipts', 'agent')).toMatchObject({ value: { record: receipt, delivery } });
    now = 100;
    expect(restarted.poll('receipts', 'agent')).toMatchObject({ value: { record: null } });
  });

  it.each([1, 23 * 1024])('charges instance count and bytes across isolated inboxes with %s-byte messages', (size) => {
    const { box } = fixture();
    let full = 0;
    for (const inbox of v7InboxSchema.options) {
      for (let id = 0; id < v7MailboxLimits.inboxCount; id++) {
        const result = box.send(inbox, v7InboxRule(inbox).sender, mail(inbox, id, size), inbox === 'receipts' ? v7MailboxLimits.ttlMs : undefined);
        if (!result.ok) {
          expect(result.error.code).toBe('queue_full');
          full++;
        }
      }
    }
    expect(full).toBeGreaterThan(0);
    const { count, total } = box.usage();
    if (size === 1) expect(count).toBe(v7MailboxLimits.instanceCount);
    else expect(v7MailboxLimits.instanceBytes - total).toBeLessThan(Math.ceil(size * 4 / 3) + 256);
  });
});
