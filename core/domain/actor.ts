import type { Credential } from './credential.js';

export const CAPABILITIES = [
  'project:create',
  'project:propose',
  'project:submit',
  'project:read',
  'project:cancel',
  'project:approve',
  'project:reject',
  'project:preview',
  'project:undo',
  'read:execute',
  'registry:read',
  'credential:issue',
  'credential:revoke',
  'credential:read',
  'connection:manage',
  'connection:read',
  'audit:read',
  'keys:manage',
  'owner:manage',
  'ops:manage',
  'secret:manage',
  'secret:read',
  'secret:discover',
  'release:manage',
  'release:read',
  'release:approve',
  'release:request',
  'event:subscribe',
  'event:watch',
] as const;

export type Actor =
  | { kind: 'agent'; credential: Credential }
  | { kind: 'owner'; authId: string | null }
  | { kind: 'system' };

export type ActorKind = Actor['kind'];

export type Capability = (typeof CAPABILITIES)[number];

export const CAPABILITY_MATRIX = {
  'project:create': ['agent'],
  'project:propose': ['agent'],
  'project:submit': ['agent'],
  'project:read': ['agent', 'owner'],
  'project:cancel': ['agent', 'owner'],
  'project:approve': ['owner'],
  'project:reject': ['owner'],
  'project:preview': ['owner'],
  'project:undo': ['owner'],
  'read:execute': ['agent'],
  'registry:read': ['agent', 'owner', 'system'],
  'credential:issue': ['owner'],
  'credential:revoke': ['owner'],
  'credential:read': ['owner'],
  'connection:manage': ['owner'],
  'connection:read': ['owner'],
  'audit:read': ['owner'],
  'keys:manage': ['owner'],
  'owner:manage': ['owner'],
  'ops:manage': ['owner'],
  'secret:manage': ['owner'],
  'secret:read': ['owner'],
  'secret:discover': ['agent'],
  'release:manage': ['owner'],
  'release:read': ['agent', 'owner'],
  'release:approve': ['owner'],
  'release:request': ['agent'],
  'event:subscribe': ['agent'],
  'event:watch': ['owner'],
} satisfies Readonly<Record<Capability, readonly ActorKind[]>>;
