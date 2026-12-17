import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { reauthRequired } from '#core/domain/index.js';

import { Bridge, envelopeData, failure, unwrap, type CliRun } from './harness.js';

let bridge: Bridge;

const tokenShaped = /token|secret|verifier/iu;

const tokenShapedKeys = (value: unknown, path: readonly string[] = []): readonly string[] => {
  if (Array.isArray(value)) return value.flatMap((item) => tokenShapedKeys(item, path));
  if (typeof value !== 'object' || value === null) return [];
  return Object.entries(value).flatMap(([key, child]) => [
    ...(tokenShaped.test(key) ? [[...path, key].join('.')] : []),
    ...tokenShapedKeys(child, [...path, key]),
  ]);
};

const driveConsent = async (args: readonly string[]): Promise<CliRun> => {
  const session = bridge.cliSession(args);
  const printed = await session.waitForStderr(/grant access:\n(\S+)/u);
  await session.waitForStderr(/Waiting for the consent redirect/u);
  const authUrl = new URL(printed[1] ?? '');
  const redirect = new URL(authUrl.searchParams.get('redirect_uri') ?? '');
  redirect.searchParams.set('code', 'auth-code');
  redirect.searchParams.set('state', authUrl.searchParams.get('state') ?? '');
  const browser = await fetch(redirect);
  expect(browser.status).toBe(200);
  return session.done;
};

const connectionSchema = z.object({
  connection: z.object({
    id: z.string(),
    label: z.string(),
    accountEmail: z.string(),
    status: z.string(),
    grantedScopes: z.string().array(),
  }),
});

const connectionData = (run: CliRun) => connectionSchema.parse(envelopeData(run)).connection;

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/g: Google connect over the loopback flow', () => {
  it('connects an account the CLI never holds a token for', async () => {
    const run = await driveConsent(['google', 'connect', '--label', 'work']);

    expect(run.code).toBe(0);
    const connection = connectionData(run);
    expect(connection.status).toBe('active');
    expect(connection.grantedScopes).toContain('https://www.googleapis.com/auth/gmail.modify');
    expect(tokenShapedKeys(JSON.parse(run.stdout))).toEqual([]);
    expect(tokenShaped.test(run.stderr)).toBe(false);

    expect(bridge.auth.calls[0]).toEqual({
      kind: 'authorize',
      scopes: [
        'https://www.googleapis.com/auth/gmail.modify',
        'https://www.googleapis.com/auth/gmail.send',
      ],
    });
    const stored = await bridge.app.connections.findById(connection.id);
    expect(stored).toMatchObject({ refreshToken: 'fake-refresh-auth-code', status: 'active' });
    expect(await bridge.auditActions()).toContain('connection.created');
  });

  it('refuses a second connection for a label already in use', async () => {
    const run = await bridge.cli(['google', 'connect', '--label', 'personal']);

    expect(run.code).toBe(6);
    expect(run.envelope).toMatchObject({ ok: false, error: { code: 'conflict' } });
  });

  it('lists owner connections over HTTP without token material', async () => {
    const listed = unwrap(await bridge.owner.connectionsList());

    expect(listed).toMatchObject([
      {
        id: bridge.connection,
        label: 'personal',
        accountEmail: 'owner@example.com',
        status: 'active',
      },
    ]);
    expect(JSON.stringify(listed)).not.toMatch(tokenShaped);
  });

  it('refuses the connect routes to an agent credential', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'agent',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
      }),
    );

    const denied = failure(await bridge.agent(issued.token).connectionStart({ label: 'work', providers: ['gmail'] }));

    expect(denied.code).toBe('forbidden');
  });

  it('turns a dead refresh token into reauth_required and heals it through reconnect', async () => {
    const connected = connectionData(await driveConsent(['google', 'connect', '--label', 'work']));
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'reader',
        connectionId: connected.id,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
      }),
    );
    const read = ['read', 'gmail.labels.list', '--input', '{}'];

    const beforeExpiry = await bridge.cli(read, issued.token);
    expect(beforeExpiry.code).toBe(0);

    await bridge.app.connections.storeAccessToken({
      id: connected.id,
      accessToken: 'stale-access',
      accessTokenExpiresAt: '2020-01-01T00:00:00.000Z',
      refreshedAt: '2020-01-01T00:00:00.000Z',
    });
    bridge.auth.failNextRefresh(reauthRequired('Google refused the refresh token'));

    const denied = await bridge.cli(read, issued.token);
    expect(denied.code).toBe(27);
    expect(denied.envelope).toMatchObject({ ok: false, error: { code: 'reauth_required' } });
    expect(await bridge.app.connections.findById(connected.id)).toMatchObject({ status: 'needs_reconnect' });

    const stillDenied = await bridge.cli(read, issued.token);
    expect(stillDenied.code).toBe(27);

    const reconnected = connectionData(await driveConsent(['google', 'reconnect', connected.id]));
    expect(reconnected.id).toBe(connected.id);
    expect(reconnected.status).toBe('active');
    expect(await bridge.auditActions()).toContain('connection.reconnected');

    const healed = await bridge.cli(read, issued.token);
    expect(healed.code).toBe(0);
  });
});
