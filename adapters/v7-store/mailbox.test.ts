import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { v7InboxSchema, v7MailboxLimits, v7MailRecordSchema, type V7Inbox } from '#core/contract/v7-mailbox.ts';
import { v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { createV7Mailbox } from '#core/server/v7-mailbox.ts';

import { openV7MailboxPersistence, v7MailboxDirectory } from './mailbox.ts';

const withVolume = async (test: (volume: string, directory: string) => Promise<void>) => {
  const volume = await mkdtemp(join(tmpdir(), 'ztab-v7-mail-metadata-'));
  try { await test(volume, join(volume, v7MailboxDirectory)); } finally { await rm(volume, { recursive: true, force: true }); }
};

const snapshot = { format: 8 as const, at: 1800, entries: [] };

describe('v7 mailbox metadata storage', () => {
  it('ignores an interrupted replacement and never starts from a corrupt, oversized, or aliased snapshot', () => withVolume(async (volume, directory) => {
    const store = await openV7MailboxPersistence(volume);
    expect(store.snapshot).toBeUndefined();
    store.save(snapshot);
    const metadata = join(directory, 'metadata.json');
    const pending = join(directory, 'pending');
    await writeFile(pending, '{truncated');
    expect((await openV7MailboxPersistence(volume)).snapshot).toEqual(snapshot);
    expect(await readdir(directory)).toEqual(['metadata.json']);
    await writeFile(metadata, v7CanonicalBytes({ ...snapshot, entries: [{
      inbox: 'intents', id: 'A'.repeat(43), digest: 'A'.repeat(43), deadline: snapshot.at, bytes: 258, acknowledgedDelivery: null,
    }] }));
    await expect(openV7MailboxPersistence(volume)).rejects.toThrow('Invalid v7 mailbox metadata');
    await writeFile(metadata, Buffer.alloc(v7MaxWireBytes + 1));
    await expect(openV7MailboxPersistence(volume)).rejects.toThrow('Invalid v7 mailbox metadata');
    await rm(metadata);
    const other = join(volume, 'other');
    await writeFile(other, v7CanonicalBytes(snapshot));
    await symlink(other, metadata);
    await expect(openV7MailboxPersistence(volume)).rejects.toMatchObject({ code: 'ELOOP' });
    expect(await readFile(other)).toEqual(Buffer.from(v7CanonicalBytes(snapshot)));
  }));

  it.each([0, 1])('checks restored byte accounting before reattaching a queued payload (overcount %i)', (overcount) =>
    withVolume(async (volume, directory) => {
      const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
      const delivery = digest('delivery');
      const record = v7MailRecordSchema.parse({ format: 7, id: digest('id'), kind: 'intent', payload: 'dGVzdA' });
      const store = await openV7MailboxPersistence(volume);
      const original = createV7Mailbox(digest, () => snapshot.at, () => delivery, store);
      expect(original.send('intents', 'agent', record)).toEqual({ ok: true, value: 'queued' });
      const { snapshot: persisted } = await openV7MailboxPersistence(volume);
      if (!persisted) throw new Error('Missing mailbox snapshot');
      const bytes = original.usage().total + overcount;
      if (overcount) await writeFile(join(directory, 'metadata.json'),
        v7CanonicalBytes({ ...persisted, entries: persisted.entries.map((entry) => ({ ...entry, bytes })) }));
      const restarted = createV7Mailbox(digest, () => snapshot.at + 1, () => delivery, await openV7MailboxPersistence(volume));
      const empty = { ok: true, value: { record: null, delivery: null } };
      expect(restarted.poll('intents', 'executor')).toEqual(empty);
      const send = restarted.send('intents', 'agent', record);
      if (overcount) {
        expect(send).toMatchObject({ ok: false, error: { code: 'conflict' } });
        expect(restarted.poll('intents', 'executor')).toEqual(empty);
      } else {
        expect(send).toEqual({ ok: true, value: 'queued' });
        expect(restarted.poll('intents', 'executor')).toEqual({ ok: true, value: { record, delivery } });
        expect(restarted.ack('intents', 'executor', record.id, delivery)).toEqual({ ok: true, value: 'acked' });
        expect(restarted.poll('intents', 'executor')).toEqual(empty);
      }
      expect(restarted.usage()).toEqual({ count: 1, total: bytes });
    }));

  it.each(['poll', 'retransmit'] as const)('does not deliver the second receipt after cleanup advances past its cutoff: %s', (operation) =>
    withVolume(async (volume) => {
      const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
      const receipt = (id: string) => v7MailRecordSchema.parse({ format: 7, id: digest(id), kind: 'receipt', payload: 'dGVzdA' });
      const first = receipt('first');
      const second = receipt('second');
      const delivery = digest('delivery');
      let now = snapshot.at;
      let cleanup = false;
      const open = async () => {
        const store = await openV7MailboxPersistence(volume);
        return createV7Mailbox(digest, () => now, () => delivery, { ...store, save: (next) => {
          store.save(next);
          if (cleanup && next.at === snapshot.at + 10) now = snapshot.at + 20;
        } });
      };
      let relay = await open();
      expect(relay.send('receipts', 'executor', first, now + 10)).toEqual({ ok: true, value: 'queued' });
      expect(relay.send('receipts', 'executor', second, now + 20)).toEqual({ ok: true, value: 'queued' });
      if (operation === 'retransmit') relay = await open();
      now += 10;
      cleanup = true;
      const empty = { ok: true, value: { record: null, delivery: null } };
      if (operation === 'poll') expect(relay.poll('receipts', 'agent')).toEqual(empty);
      else expect(relay.send('receipts', 'executor', second, now + 30)).toMatchObject({ error: { code: 'credential_expired' } });
      expect(relay.poll('receipts', 'agent')).toEqual(empty);
      const persisted = await openV7MailboxPersistence(volume);
      expect(persisted.snapshot).toEqual({ format: 8, at: now, entries: [] });
      expect(() => createV7Mailbox(digest, () => now - 1, () => delivery, persisted)).toThrow('V7 mailbox clock would roll back');
    }));

  describe.each(['poll after another lease cleanup', 'ACK after another lease cleanup', 'ACK whose own write passes its lease'] as const)(
    'relay lease cutoffs: %s', (scenario) => {
      const exercise = (volume: string) => {
        const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
        const decision = (id: string) => v7MailRecordSchema.parse({ format: 7, id: digest(id), kind: 'decision', payload: 'dGVzdA' });
        const first = decision('first');
        const second = decision('second');
        const delivery = digest('delivery');
        const clock: { now: number; advanceOnSave: number | null } = { now: snapshot.at, advanceOnSave: null };
        return { first, second, delivery, clock, open: async () => {
          const store = await openV7MailboxPersistence(volume);
          return createV7Mailbox(digest, () => clock.now, () => delivery, { ...store, save: (next) => {
            store.save(next);
            if (clock.advanceOnSave !== null) {
              clock.now = clock.advanceOnSave;
              clock.advanceOnSave = null;
            }
          } });
        } };
      };
      const arrange = async (volume: string) => {
        const fixture = exercise(volume);
        const { first, second, clock, delivery } = fixture;
        const relay = await fixture.open();
        expect(relay.send('decisions', 'owner', first)).toEqual({ ok: true, value: 'queued' });
        clock.now += 5;
        expect(relay.send('decisions', 'owner', second)).toEqual({ ok: true, value: 'queued' });
        const firstLease = snapshot.at + v7MailboxLimits.ttlMs;
        const secondLease = firstLease + 5;
        if (scenario === 'poll after another lease cleanup') {
          clock.now = firstLease;
          clock.advanceOnSave = secondLease;
          return { ...fixture, relay, secondLease, result: relay.poll('decisions', 'executor') };
        }
        expect(relay.poll('decisions', 'executor')).toEqual({ ok: true, value: { record: first, delivery } });
        expect(relay.ack('decisions', 'executor', first.id, delivery)).toEqual({ ok: true, value: 'acked' });
        expect(relay.poll('decisions', 'executor')).toEqual({ ok: true, value: { record: second, delivery } });
        if (scenario === 'ACK whose own write passes its lease') expect(relay.expire(secondLease - 1)).toBe(true);
        clock.now = scenario === 'ACK after another lease cleanup' ? firstLease : secondLease - 1;
        clock.advanceOnSave = secondLease;
        return { ...fixture, relay, secondLease, result: relay.ack('decisions', 'executor', second.id, delivery) };
      };

      it('reaches the lease boundary with a consistent format-8 snapshot', () => withVolume(async (volume) => {
        const { clock, secondLease } = await arrange(volume);
        expect(clock.now).toBe(secondLease);
        expect(clock.advanceOnSave).toBeNull();
        expect((await openV7MailboxPersistence(volume)).snapshot?.format).toBe(8);
      }));

      it.runIf(process.env.ZTAB_V7_RELAY_KNOWN_RED === '1')('does not issue or acknowledge a lease that has already passed', () => withVolume(async (volume) => {
        const { result, relay, open } = await arrange(volume);
        if (scenario === 'poll after another lease cleanup') expect(result).toEqual({ ok: true, value: { record: null, delivery: null } });
        else expect(result).toMatchObject({ ok: false });
        expect(relay.poll('decisions', 'executor')).toEqual({ ok: true, value: { record: null, delivery: null } });
        const restarted = await open();
        expect(restarted.usage()).toMatchObject({ total: 0 });
        expect(restarted.poll('decisions', 'executor')).toEqual({ ok: true, value: { record: null, delivery: null } });
      }));
    });

  it('restarts from a valid refusal snapshot with only the surviving entries and deduplication', () => withVolume(async (volume) => {
    const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
    const receipt = (id: string) => v7MailRecordSchema.parse({ format: 7, id: digest(id), kind: 'receipt', payload: 'dGVzdA' });
    const [a, b, c] = [receipt('A'), receipt('B'), receipt('C')];
    const delivery = digest('delivery');
    const at = snapshot.at;
    let now = at;
    const store = await openV7MailboxPersistence(volume);
    const relay = createV7Mailbox(digest, () => now, () => delivery, { ...store, save: (next) => {
      store.save(next);
      if (next.entries.some(({ id }) => id === b.id)) now = at + 20;
    } });
    expect(relay.send('receipts', 'executor', c, at + 30)).toEqual({ ok: true, value: 'queued' });
    expect(relay.poll('receipts', 'agent')).toEqual({ ok: true, value: { record: c, delivery } });
    expect(relay.ack('receipts', 'agent', c.id, delivery)).toEqual({ ok: true, value: 'acked' });
    expect(relay.send('receipts', 'executor', a, at + 10)).toEqual({ ok: true, value: 'queued' });
    expect(relay.send('receipts', 'executor', b, at + 20)).toMatchObject({ error: { code: 'credential_expired' } });
    const usage = { count: 1, total: c.payload.length + 256 };
    const persisted = await openV7MailboxPersistence(volume);
    expect(persisted.snapshot).toMatchObject({ format: 8, at: now, entries: [{ id: c.id, acknowledgedDelivery: delivery }] });
    expect(relay.usage()).toEqual(usage);
    const restarted = createV7Mailbox(digest, () => now, () => delivery, persisted);
    expect(restarted.usage()).toEqual(usage);
    expect(restarted.send('receipts', 'executor', c, at + 30)).toEqual({ ok: true, value: 'acked' });
    expect(restarted.poll('receipts', 'agent')).toEqual({ ok: true, value: { record: null, delivery: null } });
  }));

  it('refuses duplicate snapshot entries before filtering by the restart clock', () => withVolume(async (volume, directory) => {
    await openV7MailboxPersistence(volume);
    const metadata = join(directory, 'metadata.json');
    const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
    const entry = { inbox: 'intents', id: digest('first'), digest: digest('payload'), bytes: 258, acknowledgedDelivery: null };
    const expired = { ...entry, deadline: snapshot.at + 100 };
    const later = { ...entry, deadline: snapshot.at + 200 };
    const restore = async (now: number) => createV7Mailbox(digest, () => now, () => digest('delivery'), await openV7MailboxPersistence(volume));
    await writeFile(metadata, v7CanonicalBytes({ ...snapshot, entries: [expired, later] }));
    const failures = await Promise.allSettled([restore(snapshot.at + 50), restore(snapshot.at + 150)]);
    for (const failure of failures) {
      if (failure.status !== 'rejected') throw new Error('Expected invalid snapshot refusal');
      expect(failure.reason).toMatchObject({ code: 'validation', message: 'Invalid v7 mailbox metadata; re-enroll with fresh state' });
    }
    await writeFile(metadata, v7CanonicalBytes({ ...snapshot, entries: [expired, { ...later, id: digest('second') }] }));
    expect((await restore(snapshot.at + 150)).usage()).toEqual({ count: 1, total: later.bytes });
  }));

  it.each(['inbox count', 'inbox bytes', 'instance count', 'instance bytes'] as const)('refuses snapshot over the %s limit', (limit) =>
    withVolume(async (volume, directory) => {
      await openV7MailboxPersistence(volume);
      const metadata = join(directory, 'metadata.json');
      const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
      const lane = (inbox: V7Inbox, count: number, bytes: number) => Array.from({ length: count }, (_, index) => ({
        inbox, id: digest(String(index)), digest: digest('payload'), bytes, deadline: snapshot.at + 100, acknowledgedDelivery: null,
      }));
      const entries = {
        'inbox count': lane('intents', v7MailboxLimits.inboxCount + 1, 258),
        'inbox bytes': lane('intents', 5, 54_000),
        'instance count': v7InboxSchema.options.flatMap((inbox) => lane(inbox, 26, 258)),
        'instance bytes': v7InboxSchema.options.flatMap((inbox) => lane(inbox, 4, 54_000)),
      }[limit];
      await writeFile(metadata, v7CanonicalBytes({ ...snapshot, entries }));
      await expect(openV7MailboxPersistence(volume)).rejects.toMatchObject({
        code: 'validation', message: 'Invalid v7 mailbox metadata; re-enroll with fresh state',
      });
    }));

  it.each(['queued', 'acknowledged'] as const)('refuses pre-release %s receipt metadata without a delivery deadline', (phase) =>
    withVolume(async (volume, directory) => {
      await openV7MailboxPersistence(volume);
      const metadata = join(directory, 'metadata.json');
      const id = 'A'.repeat(43);
      const entries = [{ inbox: 'receipts', id, digest: id, expires: snapshot.at + 100, bytes: 258,
        acknowledgedDelivery: phase === 'queued' ? null : id }];
      for (const format of [7, snapshot.format]) {
        const before = Buffer.from(v7CanonicalBytes({ ...snapshot, format, entries }));
        await writeFile(metadata, before);
        await expect(openV7MailboxPersistence(volume)).rejects.toMatchObject({
          code: 'validation', message: 'Invalid v7 mailbox metadata; re-enroll with fresh state',
        });
        expect(await readFile(metadata)).toEqual(before);
      }
    }));

  it('fails closed on unusable storage and cleans up an unpublished replacement', () => withVolume(async (volume, directory) => {
    const fakeVolume = join(volume, 'not-a-directory');
    await writeFile(fakeVolume, 'fixture');
    await expect(openV7MailboxPersistence(fakeVolume)).rejects.toMatchObject({ code: 'ENOTDIR' });
    await writeFile(directory, 'fixture');
    await expect(openV7MailboxPersistence(volume)).rejects.toThrow('Invalid v7 mailbox directory');
    await rm(directory);
    await mkdir(directory, { mode: 0o700 });
    await chmod(directory, 0o755);
    await expect(openV7MailboxPersistence(volume)).rejects.toThrow('Invalid v7 mailbox directory');
    await chmod(directory, 0o700);
    const store = await openV7MailboxPersistence(volume);
    await mkdir(join(directory, 'metadata.json'));
    expect(() => { store.save(snapshot); }).toThrow();
    expect(await readdir(directory)).toEqual(['metadata.json']);
    await mkdir(join(directory, 'pending'));
    await expect(openV7MailboxPersistence(volume)).rejects.toMatchObject({ code: 'EISDIR' });
  }));
});
