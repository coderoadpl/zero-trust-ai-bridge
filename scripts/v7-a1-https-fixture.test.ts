import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';

import { expect, it } from 'vitest';

import { a1FixturePath, createA1Fixture } from './v7-a1-https-fixture.ts';
import { requestV7Loopback } from './v7-fixture.ts';

it('serves exactly the pinned A1 request and never reflects the provider credential', async () => {
  const host = 'fixture.example.test';
  const token = randomBytes(32).toString('hex');
  const server = createServer(createA1Fixture(host, token));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('test fixture did not listen');
    const headers = { authorization: `Bearer ${token}` };
    const accepted = await requestV7Loopback(address.port, a1FixturePath, { host, headers });
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toEqual([{ entity_id: 'sensor.v7_synthetic_trial' }]);
    for (const [path, controls] of [[`${a1FixturePath}?x=1`, { host, headers }], ['/other', { host, headers }],
      [a1FixturePath, { host: 'different.example.test', headers }], [a1FixturePath, { host, headers, method: 'POST' }],
      [a1FixturePath, { host, headers: { authorization: `Bearer ${'0'.repeat(64)}` } }]] as const) {
      const denied = await requestV7Loopback(address.port, path, controls);
      expect(denied.status).toBe(404);
      expect(await denied.text()).toBe('{}');
    }
  } finally { await new Promise<void>((resolve) => { server.close(() => { resolve(); }); }); }
});
