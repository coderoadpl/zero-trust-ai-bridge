import { describe, expect, it } from 'vitest';

import {
  homeAssistantClientFrameSchema,
  homeAssistantUpstreamFrameSchema,
  parseHomeAssistantJson,
  websocketOriginOf,
  websocketOriginSchema,
  websocketRule,
} from './home-assistant.js';

const rule = { host: 'ha.example.test', scheme: 'https' } as const;

describe('Home Assistant protocol vocabulary', () => {
  it('rejects malformed or non-canonical origins and preserves an explicitly scoped path', () => {
    for (const value of ['not a URL', 'https://ha.example.test', 'wss://ha.example.test/', 'ws://127.0.0.1:8080', 'wss://user@ha.example.test']) {
      expect(websocketOriginSchema.safeParse(value).success).toBe(false);
    }
    expect(websocketOriginOf(rule)).toBe('wss://ha.example.test');
    expect(websocketOriginOf({ ...rule, port: 443 })).toBe('wss://ha.example.test');
    const custom = { ...rule, websocketPath: '/custom/ws' };
    expect(websocketRule({ hosts: [custom] }, { origin: websocketOriginOf(rule), path: '/custom/ws' })).toEqual(custom);
    expect(websocketRule({ hosts: [custom] }, { origin: websocketOriginOf(rule), path: '/api/websocket' })).toBeUndefined();
  });

  it('accepts a null id only on upstream frames, including a coalesced reply', () => {
    const reply = { id: null, type: 'result', success: false, error: { code: 'invalid_format', message: 'id required' } };
    expect(homeAssistantUpstreamFrameSchema.parse(reply)).toEqual(reply);
    expect(homeAssistantUpstreamFrameSchema.parse([reply, { id: 1, type: 'event' }])).toEqual([reply, { id: 1, type: 'event' }]);
    const command = { id: null, type: 'get_states' };
    expect(homeAssistantClientFrameSchema.safeParse(command).success).toBe(false);
    expect(homeAssistantClientFrameSchema.safeParse([{ id: 1, type: 'get_states' }, command]).success).toBe(false);
  });

  it('refuses malformed JSON before it reaches any protocol schema', () => {
    expect(parseHomeAssistantJson('{')).toBeUndefined();
    expect(parseHomeAssistantJson('null')).toBeNull();
  });
});
