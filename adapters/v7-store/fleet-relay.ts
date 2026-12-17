import type { PGlite } from '@electric-sql/pglite';
import { z } from 'zod';

import { fleetRelayLimits, fleetRelaySnapshotSchema, type FleetRelaySnapshot } from '#core/contract/v7-fleet-relay.ts';
import { parseV7Canonical, v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import type { FleetRelayPersistence } from '#core/server/v7-fleet-relay.ts';

const decoder = new TextDecoder();
const encoder = new TextEncoder();
const maximum = fleetRelayLimits.snapshotBytes;
const encode = (snapshot: FleetRelaySnapshot) => decoder.decode(v7CanonicalBytes(fleetRelaySnapshotSchema.parse(snapshot)));
const schemaExists = z.tuple([z.strictObject({ present: z.boolean() })]);
const row = z.tuple([z.strictObject({ snapshot: z.string().max(maximum) })]);
const singleton = z.tuple([z.strictObject({ slot: z.literal(1) })]);

export const createFleetRelayPersistence = async (db: PGlite): Promise<FleetRelayPersistence> => {
  const snapshot = await db.transaction(async (tx) => {
    const [{ present }] = schemaExists.parse((await tx.query(`SELECT to_regclass('public.fleet_relay_state') IS NOT NULL AS present`)).rows);
    if (!present) {
      await tx.exec(`CREATE TABLE public.fleet_relay_state (
        slot SMALLINT PRIMARY KEY CHECK (slot = 1),
        snapshot TEXT NOT NULL CHECK (octet_length(snapshot) <= ${maximum})
      )`);
      await tx.query('INSERT INTO public.fleet_relay_state (slot, snapshot) VALUES (1, $1)', [encode({ version: 1, at: 0, entries: [], revoked: [] })]);
    }
    const [stored] = row.parse((await tx.query(`SELECT CASE WHEN octet_length(snapshot) <= $1 THEN snapshot END AS snapshot
      FROM public.fleet_relay_state LIMIT 2`, [maximum])).rows);
    const parsed = parseV7Canonical(fleetRelaySnapshotSchema, encoder.encode(stored.snapshot), maximum);
    if (!parsed.ok) throw new Error('Invalid fleet relay metadata');
    return parsed.value;
  });
  return {
    snapshot,
    save: async (previous, next) => {
      singleton.parse((await db.query(`UPDATE public.fleet_relay_state SET snapshot = $1
        WHERE slot = 1 AND snapshot = $2 RETURNING slot`, [encode(next), encode(previous)])).rows);
    },
  };
};
