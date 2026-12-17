import { timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

const result = '[{"entity_id":"sensor.v7_synthetic_trial"}]';
export const a1FixturePath = '/api/states';

export const createA1Fixture = (host: string, token: string) => {
  const expected = Buffer.from(`Bearer ${token}`);
  return (req: IncomingMessage, res: ServerResponse) => {
    const received = Buffer.from(req.headers.authorization ?? '');
    const admitted = req.method === 'GET' && req.headers.host === host && req.url === a1FixturePath &&
      received.length === expected.length && timingSafeEqual(received, expected);
    res.writeHead(admitted ? 200 : 404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(admitted ? result : '{}');
  };
};
