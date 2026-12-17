import { describe, expect, it } from 'vitest';

import { GmailStub } from './stub-server.js';

describe('GmailStub', () => {
  it('records the request, answers an unknown route with 404 and stops idempotently', async () => {
    const stub = new GmailStub();
    await stub.start();

    const response = await fetch(`${stub.rootUrl}/nowhere?q=1`, { method: 'POST', body: 'payload' });

    expect(response.status).toBe(404);
    expect(stub.requests).toEqual([
      { method: 'POST', path: '/nowhere', query: '?q=1', body: 'payload', authorization: undefined },
    ]);

    await stub.stop();
    await stub.stop();
  });

  it('answers fixture routes with empty 204 responses', async () => {
    const stub = new GmailStub();
    await stub.start();
    try {
      const response = await fetch(`${stub.rootUrl}/gmail/v1/users/me/labels/Label_12`, { method: 'DELETE' });

      expect(response.status).toBe(204);
      await expect(response.text()).resolves.toBe('');
      expect(stub.requests.at(-1)).toMatchObject({ method: 'DELETE', path: '/gmail/v1/users/me/labels/Label_12' });
    } finally {
      await stub.stop();
    }
  });
});
