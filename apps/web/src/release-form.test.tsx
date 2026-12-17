import { describe, expect, it } from 'vitest';

import type { ReleaseProfilePublic } from '#core/contract/index.js';
import { ReleaseTargetInputSchema, type ReleaseTargetInput } from '#core/domain/index.js';

import {
  decidedByText,
  durationText,
  durationWords,
  grantModeText,
  emptyProfileDraft,
  grantsAffected,
  missingProfileFields,
  parseDuration,
  profileConfigFromDraft,
  profileDraftFrom,
  profilePatch,
  releaseTargetText,
  targetWords,
  type ProfileDraft,
} from './release-form.js';

const profileId = '00000000-0000-4000-8000-000000000601';
const credentialId = '00000000-0000-4000-8000-000000000701';
const at = '2026-11-20T08:00:00.000Z';

const profile = (overrides: Partial<ReleaseProfilePublic> = {}): ReleaseProfilePublic => ({
  id: profileId,
  name: 'gh-fleet',
  description: 'gh on the fleet',
  secret: { id: '00000000-0000-4000-8000-000000000501', pool: 'fleet-test', name: 'github-agent' },
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: 600 },
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: at,
  updatedAt: at,
  deletedAt: null,
  grants: [
    {
      credentialId,
      credential: 'node-exec',
      mode: 'approval',
      leaseSeconds: null,
      releasesPerDay: 500,
      leaseUntil: null,
      leaseConfigVersion: null,
      leaseLive: false,
      createdAt: at,
      removedAt: null,
    },
  ],
  ...overrides,
});

const draft = (overrides: Partial<ProfileDraft>): ProfileDraft => ({ ...emptyProfileDraft, ...overrides });

const configOf = (overrides: Partial<ProfileDraft>, valueKind: 'token' | 'basic' = 'token') => profileConfigFromDraft(draft(overrides), valueKind);

describe('durations', () => {
  it('reads the CLI duration grammar and writes the shortest unit', () => {
    expect([parseDuration('Run limit', '90'), parseDuration('Run limit', ' 10m '), parseDuration('Run limit', '2h'), parseDuration('Run limit', '1d')]).toEqual([
      { ok: true, value: 90 },
      { ok: true, value: 600 },
      { ok: true, value: 7200 },
      { ok: true, value: 86_400 },
    ]);
    expect(parseDuration('Run limit', 'soon')).toEqual({ ok: false, message: 'Run limit must be a whole number followed by s, m, h or d (seconds when no unit).' });
    expect([durationText(3600), durationText(600), durationText(90)]).toEqual(['1h', '10m', '90s']);
    expect([durationWords(3600), durationWords(600), durationWords(90), durationWords(86_400), durationWords(172_800)]).toEqual(['1\u00a0h', '10\u00a0min', '90\u00a0s', '1\u00a0day', '48\u00a0h']);
  });
});

describe('releaseTargetText', () => {
  it('writes every target in the grammar of PRD §3.54', () => {
    const targets: ReleaseTargetInput[] = [
      { kind: 'env', name: 'GH_TOKEN' },
      { kind: 'file', pathEnv: 'TOKEN_FILE' },
      { kind: 'stdin', trailingNewline: true },
      { kind: 'stdin', trailingNewline: false },
      { kind: 'arg' },
      { kind: 'kubectl_exec_credential', expirySeconds: 600 },
      { kind: 'git_credential', host: 'git.example.com' },
      { kind: 'git_credential', host: 'git.example.com', username: 'agent' },
      { kind: 'stdout' },
    ];
    expect(targets.map(releaseTargetText)).toEqual([
      'env:GH_TOKEN',
      'file:TOKEN_FILE',
      'stdin',
      'stdin:no-newline',
      'arg',
      'kubectl-exec-credential:10m',
      'git-credential:git.example.com',
      'git-credential:git.example.com:agent',
      'stdout',
    ]);
  });
});

describe('profileConfigFromDraft', () => {
  it('builds each target with its command and the local warnings of PRD §3.50', () => {
    expect(configOf({ envName: ' GH_TOKEN ', executable: '/usr/bin/gh', freeArgs: 'any', maxRun: '10m' })).toEqual({
      ok: true,
      value: {
        target: { kind: 'env', name: 'GH_TOKEN' },
        command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: 600 },
        argvAcknowledged: false,
        warnings: [{ reason: 'free_args_any', message: 'the device may append any arguments after the fixed ones; they reach the owner as untrusted text' }],
      },
    });
    expect(configOf({ targetKind: 'file', pathEnv: 'TOKEN_FILE', executable: '/usr/bin/tool', fixedArgs: '' }, 'basic')).toMatchObject({
      ok: true,
      value: { target: { kind: 'file', pathEnv: 'TOKEN_FILE' }, command: { fixedArgs: [], maxRunSeconds: null }, warnings: [] },
    });
    expect(
      configOf({
        targetKind: 'stdin',
        trailingNewline: false,
        executable: '/usr/bin/docker',
        sha256: 'a'.repeat(64),
        fixedArgs: 'login\n--password-stdin\r\n\n',
      }),
    ).toMatchObject({ ok: true, value: { target: { kind: 'stdin', trailingNewline: false }, command: { sha256: 'a'.repeat(64), fixedArgs: ['login', '--password-stdin'] } } });
    expect(configOf({ targetKind: 'arg', executable: '/usr/bin/tool', fixedArgs: '--token={{ztab:value}}', argvAcknowledged: true })).toMatchObject({
      ok: true,
      value: { argvAcknowledged: true, warnings: [{ reason: 'argv_visible' }] },
    });
    expect(configOf({ targetKind: 'kubectl_exec_credential', expiry: '10m', executable: '/ignored', argvAcknowledged: true })).toEqual({
      ok: true,
      value: { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, argvAcknowledged: false, warnings: [] },
    });
    expect(configOf({ targetKind: 'git_credential', gitHost: ' git.example.com ', gitUsername: ' agent ' })).toMatchObject({
      ok: true,
      value: { target: { kind: 'git_credential', host: 'git.example.com', username: 'agent' }, command: null },
    });
    expect(configOf({ targetKind: 'git_credential', gitHost: 'git.example.com' }, 'basic')).toMatchObject({ ok: true, value: { target: { kind: 'git_credential', host: 'git.example.com' } } });
    expect(configOf({ targetKind: 'stdout' }, 'basic')).toMatchObject({ ok: true, value: { target: { kind: 'stdout' }, warnings: [{ reason: 'stdout_read' }] } });
  });

  it('refuses a draft the bridge would refuse, naming the reason', () => {
    const message = (result: ReturnType<typeof configOf>): string => (result.ok ? 'accepted' : result.message);
    expect(message(configOf({ envName: 'GH_TOKEN' }))).toBe('Enter the full path of the program to run, e.g. /usr/bin/gh.');
    expect(configOf({ envName: 'GH_TOKEN' })).toMatchObject({ ok: false, field: 'executable' });
    expect(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', fixedArgs: '[' })).toMatchObject({ ok: true, value: { command: { fixedArgs: ['['] } } });
    expect(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', maxRun: 'soon' })).toMatchObject({ ok: false, field: 'maxRun' });
    expect(configOf({ targetKind: 'kubectl_exec_credential', expiry: 'soon' })).toMatchObject({ ok: false, field: 'expiry' });
    expect(message(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', fixedArgs: Array.from({ length: 33 }, (_, index) => `arg${String(index)}`).join('\n') }))).toContain(
      'at most 32 fixed arguments',
    );
    expect(message(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', maxRun: 'later' }))).toContain('Run limit must be');
    expect(message(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', sha256: 'XYZ' }))).toContain('SHA-256 pin');
    expect(message(configOf({ envName: 'GH_TOKEN', executable: 'gh' }))).toContain('(executable_not_absolute)');
    expect(message(configOf({ envName: 'PATH', executable: '/usr/bin/gh' }))).toContain('(env_name_refused)');
    expect(message(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh' }, 'basic'))).toContain('(target_value_kind)');
    expect(message(configOf({ targetKind: 'arg', executable: '/usr/bin/tool', fixedArgs: '{{ztab:value}}' }))).toContain('(argv_unacknowledged)');
    expect(message(configOf({ targetKind: 'kubectl_exec_credential', expiry: 'ten' }))).toContain('Credential expiry must be');
    expect(message(configOf({ targetKind: 'kubectl_exec_credential', expiry: '2h' }))).toContain('The target is out of bounds');
    expect(message(configOf({ targetKind: 'git_credential', gitHost: 'git.example.com:8443' }))).toContain('The target is out of bounds');
    expect(message(configOf({ targetKind: 'git_credential', gitHost: 'git.example.com' }))).toContain('(target_value_kind)');
  });
});

describe('fixed arguments round trip', () => {
  it.each([[['api', '']], [['api', '', 'x']], [['  ', 'list']], [['a\nb']], [['issue', 'list']], [[]]] as const)('a description-only edit of %j sends no command patch', (fixedArgs) => {
    const stored = profile({ command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [...fixedArgs], freeArgs: 'none', maxRunSeconds: null } });
    const config = configOf(profileDraftFrom(stored));
    if (!config.ok) throw new Error(config.message);
    expect(config.value.command?.fixedArgs).toEqual(fixedArgs);
    expect(profilePatch(stored, config.value, 'new words')).toEqual({ ok: true, value: { description: 'new words' } });
  });

  it('keeps inner blank lines as empty arguments, drops only trailing ones, and shows arguments lines cannot hold as a JSON array', () => {
    expect(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', fixedArgs: 'api\n\nx\r\n\n' })).toMatchObject({ ok: true, value: { command: { fixedArgs: ['api', '', 'x'] } } });
    expect(profileDraftFrom(profile({ command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api', ''], freeArgs: 'none', maxRunSeconds: null } }))).toMatchObject({
      fixedArgs: '["api",""]',
      fixedArgsAsJson: true,
    });
    expect(profileDraftFrom(profile({ command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['issue', 'list'], freeArgs: 'none', maxRunSeconds: null } }))).toMatchObject({
      fixedArgs: 'issue\nlist',
      fixedArgsAsJson: false,
    });
    expect(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', fixedArgs: '["a b", "", "c\\nd"]', fixedArgsAsJson: true })).toMatchObject({
      ok: true,
      value: { command: { fixedArgs: ['a b', '', 'c\nd'] } },
    });
    expect(configOf({ envName: 'GH_TOKEN', executable: '/usr/bin/gh', fixedArgs: '["api", 1]', fixedArgsAsJson: true })).toEqual({
      ok: false,
      message: 'Enter the fixed arguments as a JSON array of strings, e.g. ["api", ""].',
      field: 'fixedArgs',
    });
  });
});

describe('profile edits', () => {
  it('reads a stored profile back into the form and changes only what the owner changed', () => {
    const stored = profile();
    const loaded = profileDraftFrom(stored);
    expect(loaded).toMatchObject({ targetKind: 'env', envName: 'GH_TOKEN', executable: '/usr/bin/gh', fixedArgs: '', freeArgs: 'any', maxRun: '10m', description: 'gh on the fleet' });
    expect(profileDraftFrom(profile({ command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['issue', 'list'], freeArgs: 'none', maxRunSeconds: null } })).fixedArgs).toBe('issue\nlist');
    const same = configOf(loaded);
    if (!same.ok) throw new Error(same.message);
    expect(profilePatch(stored, same.value, ' gh on the fleet ')).toEqual({ ok: false, message: 'Nothing changed.' });
    expect(profilePatch(stored, same.value, 'gh issues only')).toEqual({ ok: true, value: { description: 'gh issues only' } });

    const narrowed = configOf({ ...loaded, freeArgs: 'none', sha256: 'b'.repeat(64) });
    if (!narrowed.ok) throw new Error(narrowed.message);
    const patch = profilePatch(stored, narrowed.value, loaded.description);
    expect(patch).toEqual({ ok: true, value: { command: { executable: '/usr/bin/gh', sha256: 'b'.repeat(64), fixedArgs: [], freeArgs: 'none', maxRunSeconds: 600 } } });
    expect(patch.ok ? grantsAffected(stored, patch.value) : []).toEqual([
      { reason: 'grants_affected', message: 'the change ends the leases of these grants and refuses their approved, uncollected releases', credentials: ['node-exec'] },
    ]);
    expect(grantsAffected(stored, { description: 'only words' })).toEqual([]);

    const helper = configOf({ ...loaded, targetKind: 'kubectl_exec_credential', expiry: '5m' });
    if (!helper.ok) throw new Error(helper.message);
    expect(profilePatch(stored, helper.value, loaded.description)).toEqual({
      ok: true,
      value: { target: { kind: 'kubectl_exec_credential', expirySeconds: 300 }, command: null },
    });
    const removedGrant = profile({ grants: stored.grants.map((grant) => ({ ...grant, removedAt: at })) });
    expect(grantsAffected(removedGrant, { target: { kind: 'stdout' } })).toEqual([]);
  });

  it('reads every target kind and an acknowledged arg profile back', () => {
    const targets: ReleaseProfilePublic['target'][] = [
      { kind: 'file', pathEnv: 'TOKEN_FILE' },
      { kind: 'stdin', trailingNewline: false },
      { kind: 'kubectl_exec_credential', expirySeconds: 3600 },
      { kind: 'git_credential', host: 'git.example.com' },
      { kind: 'git_credential', host: 'git.example.com', username: 'agent' },
      { kind: 'stdout' },
    ];
    expect(targets.map((target) => profileDraftFrom(profile({ target, command: null })))).toMatchObject([
      { targetKind: 'file', pathEnv: 'TOKEN_FILE', executable: '' },
      { targetKind: 'stdin', trailingNewline: false },
      { targetKind: 'kubectl_exec_credential', expiry: '1h' },
      { targetKind: 'git_credential', gitHost: 'git.example.com', gitUsername: '' },
      { targetKind: 'git_credential', gitUsername: 'agent' },
      { targetKind: 'stdout' },
    ]);
    const arg = profile({
      target: { kind: 'arg' },
      command: { executable: '/usr/bin/tool', sha256: 'c'.repeat(64), fixedArgs: ['{{ztab:value}}'], freeArgs: 'none', maxRunSeconds: null },
      argvAcknowledged: true,
    });
    const loaded = profileDraftFrom(arg);
    expect(loaded).toMatchObject({ targetKind: 'arg', sha256: 'c'.repeat(64), maxRun: '', argvAcknowledged: true });
    const unchanged = configOf(loaded);
    if (!unchanged.ok) throw new Error(unchanged.message);
    expect(profilePatch(arg, unchanged.value, arg.description)).toEqual({ ok: false, message: 'Nothing changed.' });
    const toEnv = configOf({ ...loaded, targetKind: 'env', envName: 'TOKEN' });
    if (!toEnv.ok) throw new Error(toEnv.message);
    expect(profilePatch(arg, toEnv.value, arg.description)).toEqual({ ok: true, value: { target: { kind: 'env', name: 'TOKEN' }, argvAcknowledged: false } });
  });
});

describe('missingProfileFields', () => {
  it('names every empty required field of the chosen target and command, in form order', () => {
    expect(missingProfileFields(draft({}))).toEqual([
      ['envName', 'Enter the variable name, e.g. GH_TOKEN.'],
      ['executable', 'Enter the full path of the program to run, e.g. /usr/bin/gh.'],
    ]);
    expect(missingProfileFields(draft({ targetKind: 'file', executable: ' ' })).map(([field]) => field)).toEqual(['pathEnv', 'executable']);
    expect(missingProfileFields(draft({ targetKind: 'kubectl_exec_credential', expiry: '' })).map(([field]) => field)).toEqual(['expiry']);
    expect(missingProfileFields(draft({ targetKind: 'git_credential' })).map(([field]) => field)).toEqual(['gitHost']);
    expect(missingProfileFields(draft({ targetKind: 'stdout' }))).toEqual([]);
    expect(missingProfileFields(draft({ envName: 'GH_TOKEN', executable: '/usr/bin/gh' }))).toEqual([]);
  });
});

describe('decidedByText', () => {
  it('names who decided and whether a lease was opened', () => {
    expect([
      decidedByText({ decidedBy: null, openedLease: false, status: 'pending' }),
      decidedByText({ decidedBy: 'owner', openedLease: true, status: 'collected' }),
      decidedByText({ decidedBy: 'lease', openedLease: false, status: 'collect_expired' }),
      decidedByText({ decidedBy: 'owner', openedLease: false, status: 'approved' }),
    ]).toEqual(['', 'You allowed it and started a lease', 'Allowed by your lease', 'You allowed it']);
  });
  it('says only you rejected it on a rejection and nothing where no decision granted the value', () => {
    expect(decidedByText({ decidedBy: 'owner', openedLease: false, status: 'rejected' })).toBe('You rejected it');
    expect(decidedByText({ decidedBy: 'owner', openedLease: false, status: 'rejected' }).toLowerCase()).not.toContain('allowed');
    expect(['cancelled', 'expired', 'refused'].map((status) => decidedByText({ decidedBy: 'owner', openedLease: false, status: status === 'cancelled' ? 'cancelled' : status === 'expired' ? 'expired' : 'refused' }))).toEqual(['', '', '']);
  });
});

describe('owner words', () => {
  it('says where each target puts the value and what each grant allows', () => {
    expect(
      [
        { kind: 'env', name: 'TOKEN' },
        { kind: 'file', pathEnv: 'TOKEN_FILE' },
        { kind: 'stdin', trailingNewline: true },
        { kind: 'arg' },
        { kind: 'kubectl_exec_credential', expirySeconds: 300 },
        { kind: 'git_credential', host: 'git.example.com' },
        { kind: 'stdout' },
      ].map((target) => targetWords(ReleaseTargetInputSchema.parse(target))),
    ).toEqual([
      'the environment variable TOKEN',
      'a private file whose path is in TOKEN_FILE',
      'its standard input',
      'a command argument',
      'a kubectl credential valid for 5m',
      'a git credential for git.example.com',
      'its printed output',
    ]);
    expect([grantModeText({ mode: 'approval', leaseSeconds: null }), grantModeText({ mode: 'lease', leaseSeconds: 3600 })]).toEqual(['asks you every time', 'lease of 1\u00a0h']);
  });
});
