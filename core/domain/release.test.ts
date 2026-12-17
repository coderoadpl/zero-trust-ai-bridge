import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  ReleaseClaimSchema,
  ReleaseCommandSchema,
  ReleaseGrantSchema,
  ReleaseProfileSchema,
  ReleaseStatusSchema,
  ReleaseTargetSchema,
  RELEASE_VALUE_PLACEHOLDER,
  isoPlusSeconds,
  releaseBindingOf,
  releaseBindingText,
  releaseClaimRefusal,
  releaseEffectiveMode,
  releaseLeaseLength,
  releaseLeaseLive,
  releaseModeField,
  releaseTargetStartsChild,
  releaseValueKind,
  validateReleaseGrantInput,
  validateReleaseProfileConfig,
  secretReleaseMode,
  SecretReleaseSchema,
  type ReleaseClaim,
  type ReleaseCommand,
  type ReleaseGrant,
  type SecretRelease,
} from './index.js';

const id = '00000000-0000-4000-8000-000000000001';
const otherId = '00000000-0000-4000-8000-000000000002';
const now = '2026-11-20T08:00:00.000Z';
const planted = 'planted-release-VALUE-0123456789';

const propertyNames = (node: unknown): readonly string[] => {
  if (Array.isArray(node)) return node.flatMap(propertyNames);
  if (typeof node !== 'object' || node === null) return [];
  return Object.entries(node).flatMap(([key, child]: [string, unknown]) =>
    key === 'properties' && typeof child === 'object' && child !== null
      ? Object.entries(child).flatMap(([name, nested]: [string, unknown]) => [name, ...propertyNames(nested)])
      : propertyNames(child),
  );
};

const command: ReleaseCommand = { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: null };

const profile = {
  id,
  name: 'gh-fleet',
  description: 'gh on the fleet devices',
  secretId: otherId,
  target: { kind: 'env', name: 'GH_TOKEN' },
  command,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: now,
  updatedAt: now,
  deletedAt: null,
};

const approvalGrant: ReleaseGrant = {
  profileId: id,
  credentialId: otherId,
  mode: 'approval',
  leaseSeconds: null,
  releasesPerDay: 500,
  leaseUntil: null,
  leaseConfigVersion: null,
  leaseOpenedAt: null,
  createdAt: now,
  removedAt: null,
};

const leaseGrant: ReleaseGrant = { ...approvalGrant, mode: 'lease', leaseSeconds: 3600, leaseUntil: now, leaseConfigVersion: 1, leaseOpenedAt: now };

const claim: ReleaseClaim = { freeArgs: ['issue', 'list'], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'run' };

const release: SecretRelease = {
  id,
  credentialId: otherId,
  profileId: id,
  secretId: otherId,
  profileConfigVersion: 1,
  status: 'collected',
  clientRef: 'run-1',
  claim,
  peer: '100.64.0.7',
  bindingHash: 'a'.repeat(64),
  decidedBy: 'owner',
  openedLease: false,
  createdAt: now,
  decidedAt: now,
  collectableUntil: now,
  collectedAt: now,
  expiresAt: now,
  secretVersion: 2,
  refusal: null,
  report: { exitCode: 0, signal: null, durationMs: 1200 },
};

const parses = (schema: z.ZodType, input: unknown): boolean => schema.safeParse(input).success;

describe('release domain schemas', () => {
  it('holds no value in any profile, target, command, grant, claim or release field', () => {
    const forbidden = /^(?:value|values|password|plaintext|token|secret|secretValue|rawValue|valueCipher|cipher|material)$/u;
    const schemas = [ReleaseTargetSchema, ReleaseCommandSchema, ReleaseProfileSchema, ReleaseGrantSchema, ReleaseClaimSchema, SecretReleaseSchema];
    const names = schemas.flatMap((schema) => propertyNames(z.toJSONSchema(schema, { unrepresentable: 'any' })));

    expect(names).toEqual(expect.arrayContaining(['executable', 'fixedArgs', 'leaseUntil', 'bindingHash', 'secretVersion', 'refusal', 'report', 'exitCode']));
    expect(names.filter((name) => forbidden.test(name))).toEqual([]);
    expect(parses(ReleaseProfileSchema, profile)).toBe(true);
    expect(parses(ReleaseGrantSchema, approvalGrant)).toBe(true);
    expect(parses(SecretReleaseSchema, release)).toBe(true);
    expect(parses(ReleaseProfileSchema, { ...profile, value: planted })).toBe(false);
    expect(parses(ReleaseProfileSchema, { ...profile, target: { kind: 'env', name: 'GH_TOKEN', value: planted } })).toBe(false);
    expect(parses(ReleaseGrantSchema, { ...approvalGrant, value: planted })).toBe(false);
    expect(parses(SecretReleaseSchema, { ...release, value: { kind: 'token', value: planted } })).toBe(false);
    expect(parses(SecretReleaseSchema, { ...release, report: { exitCode: 0, signal: null, durationMs: 1, value: planted } })).toBe(false);
    expect(parses(ReleaseClaimSchema, { ...claim, value: planted })).toBe(false);
  });

  it('knows exactly the release statuses of PRD §3.51', () => {
    expect(ReleaseStatusSchema.options).toEqual(['pending', 'approved', 'collected', 'rejected', 'cancelled', 'expired', 'refused', 'collect_expired']);
  });

  it.each([
    [{ kind: 'env', name: 'GH_TOKEN' }, true],
    [{ kind: 'env', name: '_X9' }, true],
    [{ kind: 'env', name: `A${'B'.repeat(127)}` }, true],
    [{ kind: 'env', name: `A${'B'.repeat(128)}` }, false],
    [{ kind: 'env', name: 'gh_token' }, false],
    [{ kind: 'env', name: '9TOKEN' }, false],
    [{ kind: 'env', name: 'PATH' }, false],
    [{ kind: 'env', name: 'HOME' }, false],
    [{ kind: 'env', name: 'NODE_OPTIONS' }, false],
    [{ kind: 'env', name: 'ZTAB_TOKEN' }, false],
    [{ kind: 'env', name: 'LD_PRELOAD' }, false],
    [{ kind: 'env', name: 'DYLD_INSERT_LIBRARIES' }, false],
    [{ kind: 'file', pathEnv: 'KUBECONFIG_TOKEN_FILE' }, true],
    [{ kind: 'file', pathEnv: 'LD_LIBRARY_PATH' }, false],
    [{ kind: 'stdin', trailingNewline: true }, true],
    [{ kind: 'stdin' }, false],
    [{ kind: 'arg' }, true],
    [{ kind: 'kubectl_exec_credential', expirySeconds: 60 }, true],
    [{ kind: 'kubectl_exec_credential', expirySeconds: 3600 }, true],
    [{ kind: 'kubectl_exec_credential', expirySeconds: 59 }, false],
    [{ kind: 'kubectl_exec_credential', expirySeconds: 3601 }, false],
    [{ kind: 'git_credential', host: 'git.example.com' }, true],
    [{ kind: 'git_credential', host: 'git.example.com', username: 'agent' }, true],
    [{ kind: 'git_credential', host: 'git.example.com', username: 'agent\nevil' }, false],
    [{ kind: 'git_credential', host: 'Git.Example.com' }, false],
    [{ kind: 'stdout' }, true],
    [{ kind: 'shell' }, false],
  ])('parses the target %j: %s', (target, valid) => {
    expect(parses(ReleaseTargetSchema, target)).toBe(valid);
  });

  it.each([
    ['the minimal command', {}, true],
    ['a pinned digest and fixed arguments', { sha256: 'f'.repeat(64), fixedArgs: ['login', '{{ztab:value}}', ''], freeArgs: 'none', maxRunSeconds: 86_400 }, true],
    ['a relative executable', { executable: 'gh' }, false],
    ['a NUL in the executable', { executable: '/usr/bin/gh\u0000x' }, false],
    ['an executable of 4097 bytes', { executable: `/${'a'.repeat(4096)}` }, false],
    ['an executable of 4096 bytes in multi-byte characters', { executable: `/${'é'.repeat(2047)}a` }, true],
    ['an executable over 4096 bytes in multi-byte characters', { executable: `/${'é'.repeat(2048)}` }, false],
    ['33 fixed arguments', { fixedArgs: Array.from({ length: 33 }, () => 'x') }, false],
    ['a fixed argument of 4097 bytes', { fixedArgs: ['x'.repeat(4097)] }, false],
    ['a NUL in a fixed argument', { fixedArgs: ['a\u0000b'] }, false],
    ['an upper-case digest', { sha256: 'F'.repeat(64) }, false],
    ['a short digest', { sha256: 'f'.repeat(63) }, false],
    ['a run limit of zero', { maxRunSeconds: 0 }, false],
    ['a run limit over a day', { maxRunSeconds: 86_401 }, false],
    ['an unknown free-argument policy', { freeArgs: 'some' }, false],
  ])('parses %s: %s', (_label, overrides, valid) => {
    expect(parses(ReleaseCommandSchema, { ...command, ...overrides })).toBe(valid);
  });

  it.each([
    ['an approval grant', approvalGrant, true],
    ['a lease grant with an open lease', leaseGrant, true],
    ['a lease grant without an open lease', { ...leaseGrant, leaseUntil: null, leaseConfigVersion: null, leaseOpenedAt: null }, true],
    ['a lease grant without leaseSeconds', { ...leaseGrant, leaseSeconds: null }, false],
    ['an approval grant with leaseSeconds', { ...approvalGrant, leaseSeconds: 3600 }, false],
    ['an approval grant holding a lease', { ...approvalGrant, leaseUntil: now, leaseConfigVersion: 1, leaseOpenedAt: now }, false],
    ['a lease end without its opening', { ...leaseGrant, leaseOpenedAt: null }, false],
    ['an opening without a lease end', { ...leaseGrant, leaseUntil: null, leaseConfigVersion: null }, false],
    ['a lease end without its configVersion', { ...leaseGrant, leaseConfigVersion: null }, false],
    ['a configVersion without a lease end', { ...leaseGrant, leaseUntil: null }, false],
    ['a lease shorter than a minute', { ...leaseGrant, leaseSeconds: 59 }, false],
    ['a daily bucket of zero', { ...approvalGrant, releasesPerDay: 0 }, false],
  ])('parses %s: %s', (_label, grant, valid) => {
    expect(parses(ReleaseGrantSchema, grant)).toBe(valid);
  });

  it.each([
    ['the sample claim', claim, true],
    ['64 free arguments', { ...claim, freeArgs: Array.from({ length: 64 }, () => 'a') }, true],
    ['65 free arguments', { ...claim, freeArgs: Array.from({ length: 65 }, () => 'a') }, false],
    ['a claim over 8 KiB in total', { ...claim, freeArgs: ['a'.repeat(4096), 'b'.repeat(4096)] }, false],
    ['a NUL in a free argument', { ...claim, freeArgs: ['a\u0000'] }, false],
    ['an unknown subcommand', { ...claim, subcommand: 'shell' }, false],
  ])('parses %s: %s', (_label, input, valid) => {
    expect(parses(ReleaseClaimSchema, input)).toBe(valid);
  });

  it('keeps a purged claim and report as null and refuses an unknown refusal code', () => {
    expect(parses(SecretReleaseSchema, { ...release, claim: null, report: null })).toBe(true);
    expect(parses(SecretReleaseSchema, { ...release, status: 'refused', refusal: { code: 'forbidden', reason: 'release_disabled' } })).toBe(true);
    expect(parses(SecretReleaseSchema, { ...release, refusal: { code: 'nope', reason: 'release_disabled' } })).toBe(false);
    expect(parses(SecretReleaseSchema, { ...release, decidedBy: 'agent' })).toBe(false);
    expect(parses(SecretReleaseSchema, { ...release, clientRef: 'x'.repeat(65) })).toBe(false);
  });

  it('reads an absent secret release mode as off and stores off as absence', () => {
    expect(secretReleaseMode({})).toBe('off');
    expect(secretReleaseMode({ releaseMode: 'lease' })).toBe('lease');
    expect(releaseModeField('off')).toEqual({});
    expect(releaseModeField('approval')).toEqual({ releaseMode: 'approval' });
  });
});

const refusalReason = (result: { ok: boolean; error?: { code: string; details?: unknown } }): unknown =>
  result.ok ? null : z.looseObject({ reason: z.unknown() }).parse(result.error?.details).reason;

describe('release profile validation (PRD §3.50)', () => {
  const child = { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null } as const;

  it.each([
    ['a child target without a command', { target: { kind: 'env', name: 'GH_TOKEN' }, command: null }, 'token', 'command_mismatch'],
    ['a helper target with a command', { target: { kind: 'stdout' }, command: child }, 'token', 'command_mismatch'],
    ['a kubectl target with a command', { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: child }, 'token', 'command_mismatch'],
    ['a relative executable', { target: { kind: 'env', name: 'GH_TOKEN' }, command: { ...child, executable: 'gh' } }, 'token', 'executable_not_absolute'],
    ['an env target with a basic value', { target: { kind: 'env', name: 'GH_TOKEN' }, command: child }, 'basic', 'target_value_kind'],
    ['a stdin target with a basic value', { target: { kind: 'stdin', trailingNewline: true }, command: child }, 'basic', 'target_value_kind'],
    ['an arg target with a basic value', { target: { kind: 'arg' }, command: { ...child, fixedArgs: [RELEASE_VALUE_PLACEHOLDER] }, argvAcknowledged: true }, 'basic', 'target_value_kind'],
    ['a kubectl target with a basic value', { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null }, 'basic', 'target_value_kind'],
    ['a git target with a token and no username', { target: { kind: 'git_credential', host: 'git.example.com' }, command: null }, 'token', 'target_value_kind'],
    ['an arg target without the placeholder', { target: { kind: 'arg' }, command: { ...child, fixedArgs: ['--token'] }, argvAcknowledged: true }, 'token', 'argv_unacknowledged'],
    [
      'an arg target with the placeholder twice in one argument',
      { target: { kind: 'arg' }, command: { ...child, fixedArgs: [`${RELEASE_VALUE_PLACEHOLDER}${RELEASE_VALUE_PLACEHOLDER}`] }, argvAcknowledged: true },
      'token',
      'argv_unacknowledged',
    ],
    [
      'an arg target with the placeholder in two arguments',
      { target: { kind: 'arg' }, command: { ...child, fixedArgs: [RELEASE_VALUE_PLACEHOLDER, RELEASE_VALUE_PLACEHOLDER] }, argvAcknowledged: true },
      'token',
      'argv_unacknowledged',
    ],
    ['an arg target without the acknowledgement', { target: { kind: 'arg' }, command: { ...child, fixedArgs: [`--token=${RELEASE_VALUE_PLACEHOLDER}`] } }, 'token', 'argv_unacknowledged'],
    ['an arg target without a command', { target: { kind: 'arg' }, command: null, argvAcknowledged: true }, 'token', 'command_mismatch'],
  ] as const)('refuses %s', (_label, input, valueKind, reason) => {
    const result = validateReleaseProfileConfig({ argvAcknowledged: false, ...input }, valueKind);
    expect(result).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(refusalReason(result)).toBe(reason);
  });

  it.each(['PATH', 'HOME', 'NODE_OPTIONS', 'ZTAB_TOKEN', 'ZTAB_TOKEN_FILE', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES', 'gh_token', '9TOKEN', '', `A${'B'.repeat(128)}`])(
    'refuses the environment name %j for the env and file targets',
    (name) => {
      for (const target of [{ kind: 'env', name }, { kind: 'file', pathEnv: name }] as const) {
        const result = validateReleaseProfileConfig({ target, command: child, argvAcknowledged: false }, 'token');
        expect(refusalReason(result)).toBe('env_name_refused');
      }
    },
  );

  it.each([
    ['env', { target: { kind: 'env', name: 'GH_TOKEN' }, command: child }, 'token', []],
    ['stdin', { target: { kind: 'stdin', trailingNewline: false }, command: child }, 'token', []],
    ['file with a token', { target: { kind: 'file', pathEnv: 'TOKEN_FILE' }, command: child }, 'token', []],
    ['file with a basic value', { target: { kind: 'file', pathEnv: 'TOKEN_FILE' }, command: child }, 'basic', []],
    ['arg', { target: { kind: 'arg' }, command: { ...child, fixedArgs: ['login', `--token=${RELEASE_VALUE_PLACEHOLDER}`] }, argvAcknowledged: true }, 'token', ['argv_visible']],
    ['kubectl', { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null }, 'token', []],
    ['git with a basic value', { target: { kind: 'git_credential', host: 'git.example.com' }, command: null }, 'basic', []],
    ['git with a token and a username', { target: { kind: 'git_credential', host: 'git.example.com', username: 'agent' }, command: null }, 'token', []],
    ['stdout with a token', { target: { kind: 'stdout' }, command: null }, 'token', ['stdout_read']],
    ['stdout with a basic value', { target: { kind: 'stdout' }, command: null }, 'basic', ['stdout_read']],
    ['env with free arguments', { target: { kind: 'env', name: 'GH_TOKEN' }, command: { ...child, freeArgs: 'any' } }, 'token', ['free_args_any']],
  ] as const)('admits %s with its warnings', (_label, input, valueKind, reasons) => {
    const result = validateReleaseProfileConfig({ argvAcknowledged: false, ...input }, valueKind);
    if (!result.ok) throw new Error(`expected ok, got ${JSON.stringify(result.error)}`);
    expect(result.value.warnings.map((warning) => warning.reason)).toEqual(reasons);
    expect(result.value.config).toEqual({ argvAcknowledged: false, ...input });
    expect(parses(ReleaseTargetSchema, result.value.config.target)).toBe(true);
  });

  it('reads the value kind from the placement and the child targets from the target kind', () => {
    expect(releaseValueKind({ kind: 'basic' })).toBe('basic');
    expect(releaseValueKind({ kind: 'header' })).toBe('token');
    expect((['env', 'stdin', 'file', 'arg', 'kubectl_exec_credential', 'git_credential', 'stdout'] as const).map((kind) => releaseTargetStartsChild({ kind }))).toEqual([
      true,
      true,
      true,
      true,
      false,
      false,
      false,
    ]);
  });
});

describe('release grant validation', () => {
  const limits = { maxLeaseSeconds: 3600, defaultPerDay: 500 };

  it.each([
    ['an approval grant with the default bucket', { mode: 'approval' }, { mode: 'approval', leaseSeconds: null, releasesPerDay: 500 }],
    ['an approval grant with its own bucket', { mode: 'approval', releasesPerDay: 3 }, { mode: 'approval', leaseSeconds: null, releasesPerDay: 3 }],
    ['a lease of a minute', { mode: 'lease', leaseSeconds: 60 }, { mode: 'lease', leaseSeconds: 60, releasesPerDay: 500 }],
    ['a lease at the bound', { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 9 }, { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 9 }],
  ] as const)('admits %s', (_label, input, expected) => {
    expect(validateReleaseGrantInput(input, limits)).toEqual({ ok: true, value: expected });
  });

  it.each([
    ['an approval grant with a lease length', { mode: 'approval', leaseSeconds: 600 }, 'lease_seconds_refused'],
    ['a lease grant without a length', { mode: 'lease' }, 'lease_seconds_required'],
    ['a lease under a minute', { mode: 'lease', leaseSeconds: 59 }, 'lease_seconds_out_of_range'],
    ['a lease over ZTAB_RELEASE_MAX_LEASE_SECONDS', { mode: 'lease', leaseSeconds: 3601 }, 'lease_seconds_out_of_range'],
  ] as const)('refuses %s', (_label, input, reason) => {
    const result = validateReleaseGrantInput(input, limits);
    expect(result).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(refusalReason(result)).toBe(reason);
  });

  it('calls a lease live only for a lease grant, before its end, within the bound from its opening and for the profile configVersion it was opened for', () => {
    const lease = { mode: 'lease', leaseUntil: '2026-11-20T09:00:00.000Z', leaseConfigVersion: 2, leaseOpenedAt: '2026-11-20T08:00:00.000Z' } as const;
    const bound = { maxLeaseSeconds: 3600 };
    expect(releaseLeaseLive(lease, 2, '2026-11-20T08:59:59.000Z', bound)).toBe(true);
    expect(releaseLeaseLive(lease, 2, '2026-11-20T09:00:00.000Z', bound)).toBe(false);
    expect(releaseLeaseLive(lease, 3, '2026-11-20T08:00:00.000Z', bound)).toBe(false);
    expect(releaseLeaseLive({ ...lease, leaseUntil: null, leaseConfigVersion: null, leaseOpenedAt: null }, 2, '2026-11-20T08:00:00.000Z', bound)).toBe(false);
    expect(releaseLeaseLive({ ...lease, mode: 'approval' }, 2, '2026-11-20T08:00:00.000Z', bound)).toBe(false);
    expect(releaseLeaseLive(lease, 2, '2026-11-20T08:14:59.000Z', { maxLeaseSeconds: 900 })).toBe(true);
    expect(releaseLeaseLive(lease, 2, '2026-11-20T08:15:00.000Z', { maxLeaseSeconds: 900 })).toBe(false);
  });

  it('opens a lease for the grant length clamped to the bound in force', () => {
    expect(releaseLeaseLength({ leaseSeconds: 28_800 }, { maxLeaseSeconds: 3600 })).toBe(3600);
    expect(releaseLeaseLength({ leaseSeconds: 600 }, { maxLeaseSeconds: 3600 })).toBe(600);
    expect(releaseLeaseLength({ leaseSeconds: null }, { maxLeaseSeconds: 3600 })).toBeNull();
  });
});

describe('release binding and claim', () => {
  const claim = { freeArgs: ['issue', 'list'], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'run' } as const;
  const binding = {
    credentialId: '00000000-0000-4000-8000-000000000071',
    profileId: '00000000-0000-4000-8000-000000000061',
    profileConfigVersion: 1,
    secretId: '00000000-0000-4000-8000-000000000041',
    releaseMode: 'approval',
    grantMode: 'approval',
    grantLeaseSeconds: null,
    claim,
  } as const;

  it('renders the binding canonically, so every field it names changes the text', () => {
    const text = releaseBindingText(binding);
    expect(text).toBe(releaseBindingText({ ...binding, claim: { subcommand: 'run', cliVersion: '0.1.0', cwd: '/home/user', hostname: 'node-exec', freeArgs: ['issue', 'list'] } }));
    for (const changed of [
      { profileConfigVersion: 2 },
      { releaseMode: 'lease' as const },
      { grantMode: 'lease' as const },
      { grantLeaseSeconds: 3600 },
      { credentialId: binding.profileId },
      { claim: { ...claim, freeArgs: ['issue'] } },
      { claim: { ...claim, cwd: '/tmp' } },
    ]) {
      expect(releaseBindingText({ ...binding, ...changed })).not.toBe(text);
    }
  });

  it('binds the grant mode and the lease length clamped to the bound in force', () => {
    const { grantMode, grantLeaseSeconds, ...parts } = binding;
    expect([grantMode, grantLeaseSeconds]).toEqual(['approval', null]);
    const lease = { mode: 'lease', leaseSeconds: 28_800 } as const;
    expect(releaseBindingOf({ ...parts, grant: lease }, { maxLeaseSeconds: 3600 })).toEqual({ ...binding, grantMode: 'lease', grantLeaseSeconds: 3600 });
    expect(releaseBindingOf({ ...parts, grant: lease }, { maxLeaseSeconds: 28_800 })).toEqual({ ...binding, grantMode: 'lease', grantLeaseSeconds: 28_800 });
    expect(releaseBindingOf({ ...parts, grant: { mode: 'approval', leaseSeconds: null } }, { maxLeaseSeconds: 60 })).toEqual(binding);
  });

  it('takes the stricter of the secret and grant modes, and nothing for a secret that is off', () => {
    expect([releaseEffectiveMode('lease', 'lease'), releaseEffectiveMode('lease', 'approval'), releaseEffectiveMode('approval', 'lease'), releaseEffectiveMode('off', 'lease')]).toEqual([
      'lease',
      'approval',
      'approval',
      null,
    ]);
    expect(isoPlusSeconds('2026-11-20T08:00:00.000Z', 600)).toBe('2026-11-20T08:10:00.000Z');
  });

  const claimReason = (...input: Parameters<typeof releaseClaimRefusal>): unknown => z.looseObject({ reason: z.unknown() }).parse(releaseClaimRefusal(...input)?.details).reason;

  it('refuses an oversized claim, free arguments a profile does not admit and the value placeholder', () => {
    const admitting = { freeArgs: 'any' } as const;
    expect(releaseClaimRefusal(claim, admitting)).toBeNull();
    expect(releaseClaimRefusal({ ...claim, freeArgs: [] }, null)).toBeNull();
    expect(claimReason(claim, null)).toBe('free_args_refused');
    expect(claimReason(claim, { freeArgs: 'none' })).toBe('free_args_refused');
    expect(claimReason({ ...claim, freeArgs: ['--token={{ztab:value}}'] }, admitting)).toBe('free_args_refused');
    expect(claimReason({ ...claim, freeArgs: Array.from({ length: 65 }, () => 'a') }, admitting)).toBe('claim_too_large');
    expect(claimReason({ ...claim, cwd: 'x'.repeat(4097) }, admitting)).toBe('claim_too_large');
  });
});
