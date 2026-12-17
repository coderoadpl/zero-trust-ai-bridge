import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { eventStreamLimitsFrom, eventsSwitchOn, serverEnvSchema, SERVER_ENV_KEYS } from './config.js';

const masterKey = Buffer.alloc(32).toString('base64');
const parsed = (raw: Record<string, string>) => serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ...raw });
const refused = (raw: Record<string, string>) => !serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ...raw }).success;
const eventKeys = ['ZTAB_EVENTS', 'ZTAB_EVENTS_HEARTBEAT_SECONDS', 'ZTAB_EVENTS_IDLE_SECONDS', 'ZTAB_EVENTS_MAX_PER_CREDENTIAL', 'ZTAB_EVENTS_MAX_STREAMS'];

describe('ZTAB_EVENTS', () => {
  it('is on unless it is the literal false', () => {
    expect(SERVER_ENV_KEYS).toEqual(expect.arrayContaining(eventKeys));
    expect([{}, { ZTAB_EVENTS: '' }, { ZTAB_EVENTS: 'true' }, { ZTAB_EVENTS: 'false' }].map((raw) => eventsSwitchOn(parsed(raw)))).toEqual([true, true, true, false]);
    for (const value of ['FALSE', '0', 'off', 'no']) expect(refused({ ZTAB_EVENTS: value })).toBe(true);
  });
});

describe('event stream limits', () => {
  it('defaults to a 15 s heartbeat, a 300 s idle limit, 4 streams per principal and 64 per process', () => {
    expect(eventStreamLimitsFrom(parsed({}))).toEqual({ heartbeatSeconds: 15, idleSeconds: 300, maxPerCredential: 4, maxStreams: 64 });
    expect(
      eventStreamLimitsFrom(
        parsed({ ZTAB_EVENTS_HEARTBEAT_SECONDS: '5', ZTAB_EVENTS_IDLE_SECONDS: '30', ZTAB_EVENTS_MAX_PER_CREDENTIAL: '32', ZTAB_EVENTS_MAX_STREAMS: '1024' }),
      ),
    ).toEqual({ heartbeatSeconds: 5, idleSeconds: 30, maxPerCredential: 32, maxStreams: 1024 });
  });

  it.each([
    { ZTAB_EVENTS_HEARTBEAT_SECONDS: '4' },
    { ZTAB_EVENTS_HEARTBEAT_SECONDS: '61' },
    { ZTAB_EVENTS_IDLE_SECONDS: '29' },
    { ZTAB_EVENTS_IDLE_SECONDS: '3601' },
    { ZTAB_EVENTS_MAX_PER_CREDENTIAL: '0' },
    { ZTAB_EVENTS_MAX_PER_CREDENTIAL: '33' },
    { ZTAB_EVENTS_MAX_STREAMS: '0' },
    { ZTAB_EVENTS_MAX_STREAMS: '1025' },
    { ZTAB_EVENTS_HEARTBEAT_SECONDS: '60', ZTAB_EVENTS_IDLE_SECONDS: '119' },
    { ZTAB_EVENTS_HEARTBEAT_SECONDS: '20', ZTAB_EVENTS_IDLE_SECONDS: '30' },
  ])('refuses %j', (raw) => {
    expect(refused(raw)).toBe(true);
  });

  it('admits an idle limit of exactly twice the heartbeat', () => {
    expect(eventStreamLimitsFrom(parsed({ ZTAB_EVENTS_HEARTBEAT_SECONDS: '60', ZTAB_EVENTS_IDLE_SECONDS: '120' }))).toMatchObject({ heartbeatSeconds: 60, idleSeconds: 120 });
  });

  it('is documented with its defaults in .env.example', () => {
    const lines = readFileSync(new URL('../../.env.example', import.meta.url), 'utf8').split('\n');
    expect(lines.filter((line) => eventKeys.some((key) => line.startsWith(`${key}=`)))).toEqual([
      'ZTAB_EVENTS=true',
      'ZTAB_EVENTS_HEARTBEAT_SECONDS=15',
      'ZTAB_EVENTS_IDLE_SECONDS=300',
      'ZTAB_EVENTS_MAX_PER_CREDENTIAL=4',
      'ZTAB_EVENTS_MAX_STREAMS=64',
    ]);
  });
});
