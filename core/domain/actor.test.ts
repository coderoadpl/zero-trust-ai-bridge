import { describe, expect, it } from 'vitest';

import { CAPABILITIES, CAPABILITY_MATRIX } from './actor.js';

describe('capability matrix', () => {
  it('is exhaustive over the closed capability union', () => {
    expect(Object.keys(CAPABILITY_MATRIX).sort()).toEqual([...CAPABILITIES].sort());
  });

  it('matches the authorization surface snapshot', () => {
    expect(CAPABILITY_MATRIX).toMatchInlineSnapshot(`
      {
        "audit:read": [
          "owner",
        ],
        "connection:manage": [
          "owner",
        ],
        "connection:read": [
          "owner",
        ],
        "credential:issue": [
          "owner",
        ],
        "credential:read": [
          "owner",
        ],
        "credential:revoke": [
          "owner",
        ],
        "event:subscribe": [
          "agent",
        ],
        "event:watch": [
          "owner",
        ],
        "keys:manage": [
          "owner",
        ],
        "ops:manage": [
          "owner",
        ],
        "owner:manage": [
          "owner",
        ],
        "project:approve": [
          "owner",
        ],
        "project:cancel": [
          "agent",
          "owner",
        ],
        "project:create": [
          "agent",
        ],
        "project:preview": [
          "owner",
        ],
        "project:propose": [
          "agent",
        ],
        "project:read": [
          "agent",
          "owner",
        ],
        "project:reject": [
          "owner",
        ],
        "project:submit": [
          "agent",
        ],
        "project:undo": [
          "owner",
        ],
        "read:execute": [
          "agent",
        ],
        "registry:read": [
          "agent",
          "owner",
          "system",
        ],
        "release:approve": [
          "owner",
        ],
        "release:manage": [
          "owner",
        ],
        "release:read": [
          "agent",
          "owner",
        ],
        "release:request": [
          "agent",
        ],
        "secret:discover": [
          "agent",
        ],
        "secret:manage": [
          "owner",
        ],
        "secret:read": [
          "owner",
        ],
      }
    `);
  });
});
