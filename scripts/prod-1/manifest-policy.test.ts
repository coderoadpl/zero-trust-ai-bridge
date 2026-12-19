import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';

import {
  loadOverlay,
  overlayPath,
  promoteKustomization,
  renderOverlay,
  secretContractFile,
  validateOverlay,
  zeroCommit,
  zeroDigest,
  type OverlayFile,
} from './manifest-policy.js';
import { Prod1Failure } from './envelope.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const overlayDir = `${repoRoot}${overlayPath}`;
const hygienePolicy: unknown = JSON.parse(readFileSync(`${repoRoot}.github/oss-hygiene/policy.json`, 'utf8'));
const promotedDigest = `sha256:${'ab'.repeat(32)}`;
const promotedCommit = 'c'.repeat(40);
const files = await loadOverlay(overlayDir);

const edit = (name: string, from: string | RegExp, to: string): OverlayFile[] =>
  files.map((file) => {
    if (file.name !== name) return file;
    const text = file.text.replace(from, to);
    if (text === file.text) throw new Error(`fixture edit did not apply to ${name}`);
    return { ...file, text };
  });

const rules = (candidate: readonly OverlayFile[], requirePromoted = false): string[] =>
  validateOverlay(candidate, { requirePromoted, hygienePolicy }).map((violation) => violation.rule);

const kubectlBinary = process.env.KUBECTL ?? 'kubectl';
const kubectl = spawnSync(kubectlBinary, ['version', '--client', '--output=json'], { encoding: 'utf8' }).status === 0 ? kubectlBinary : null;

describe('prod-1 server overlay policy', () => {
  it('passes the committed overlay and refuses it as a promotion until digest and commit are pinned', () => {
    expect(validateOverlay(files, { requirePromoted: false, hygienePolicy })).toEqual([]);
    expect(rules(files, true).sort()).toEqual(['pinned-digest', 'source-commit']);
  });

  it('contains zero private strings under the OSS hygiene scanner and the shared placeholders only', () => {
    const joined = files.map((file) => file.text).join('\n');
    expect(joined).toContain('ztab.example.com');
    expect(joined).not.toMatch(/\.ts\.net|\/home\/|\/Users\/|op:\/\//u);
    expect(rules(edit('ingress.yaml', /ztab\.example\.com/gu, ['host', 'synthetic-net', 'ts', 'net'].join('.')))).toContain('oss-hygiene');
    expect(rules(edit('deployment.yaml', '[192.0.2.53]', `[${[9, 8, 7, 6].join('.')}]`))).toContain('oss-hygiene');
    expect(
      validateOverlay(edit('config.yaml', 'https://ztab.example.com', 'https://owner-bridge.example.org'), {
        requirePromoted: false,
        hygienePolicy,
        privateTerms: 'owner-bridge',
      }).map((violation) => violation.detail),
    ).toEqual(['1 private-term match(es)']);
  });

  it('pins every container to one image digest and refuses tags or unpinned images', () => {
    const rendered = renderOverlay(files);
    const images = [...rendered.text.matchAll(/image: (\S+)/gu)].map((match) => match[1]);
    expect(images.length).toBe(3);
    expect(new Set(images)).toEqual(new Set([`registry.example.com/ztab/server@${zeroDigest}`]));
    expect(rules(edit('kustomization.yaml', /digest: sha256:0+/u, 'digest: sha256:abc'))).toContain('pinned-digest');
    expect(rules(edit('kustomization.yaml', 'newName: registry.example.com/ztab/server', 'newName: registry.example.com/ztab/server:latest'))).toContain('pinned-digest');
    expect(rules(edit('deployment.yaml', '          image: ztab-server', '          image: busybox:latest'))).toContain('pinned-digest');
  });

  it('requires a default-deny NetworkPolicy and a restricted namespace', () => {
    expect(rules(edit('network-policy.yaml', / {2}policyTypes: \[Ingress, Egress\]\n {2}ingress: \[\]\n {2}egress: \[\]/u, '  policyTypes: [Ingress]\n  ingress: []'))).toContain('network-policy');
    expect(rules(edit('namespace.yaml', 'pod-security.kubernetes.io/enforce: restricted', 'pod-security.kubernetes.io/enforce: baseline'))).toContain('pod-security');
  });

  it('keeps every pod non-root, read-only, capability-free, seccomp-confined and resource-limited', () => {
    expect(rules(edit('deployment.yaml', 'runAsNonRoot: true', 'runAsNonRoot: false'))).toContain('non-root');
    expect(rules(edit('backup-cronjob.yaml', 'allowPrivilegeEscalation: false', 'allowPrivilegeEscalation: true'))).toContain('non-root');
    expect(rules(edit('deployment.yaml', /readOnlyRootFilesystem: true/u, 'readOnlyRootFilesystem: false'))).toContain('read-only-root');
    expect(rules(edit('deployment.yaml', /drop: \[ALL\]/u, 'drop: [NET_RAW]'))).toContain('capabilities');
    expect(rules(edit('deployment.yaml', /type: RuntimeDefault/u, 'type: Unconfined'))).toContain('seccomp');
    expect(rules(edit('deployment.yaml', /automountServiceAccountToken: false/u, 'automountServiceAccountToken: true'))).toContain('service-account');
    expect(rules(edit('deployment.yaml', /limits:\n\s+cpu: '1'\n/u, 'limits:\n'))).toContain('resource-limits');
    expect(rules(edit('backup-cronjob.yaml', /\n\s+fsGroup: 1000\n/u, '\n'))).toContain('volume-access');
    expect(rules(edit('backup-cronjob.yaml', 'fsGroup: 1000', 'fsGroup: 2000'))).toContain('volume-access');
  });

  it('refuses plaintext Secret objects, test-cluster reuse, templating and unlisted files', () => {
    const secret: OverlayFile = { name: 'leaked.yaml', text: 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\nstringData:\n  a: b\n' };
    const withSecret = [...edit('kustomization.yaml', '  - backup-cronjob.yaml\n', '  - backup-cronjob.yaml\n  - leaked.yaml\n'), secret];
    expect(rules(withSecret)).toContain('no-secret-objects');
    expect(rules(edit('config.yaml', "ZTAB_BACKUP_KEEP: '7'", "ZTAB_BACKUP_KEEP: '7'\n  ZTAB_MASTER_KEY: placeholder"))).toContain('no-secret-objects');
    expect(rules(edit('kustomization.yaml', '  - backup-cronjob.yaml\n', '  - ../../../test-cluster/server.yaml\n'))).toEqual(expect.arrayContaining(['no-test-cluster', 'render']));
    expect(rules(edit('config.yaml', 'https://ztab.example.com', '{{ .Values.origin }}'))).toContain('no-templating');
    expect(rules([...files, { name: 'extra.yaml', text: 'kind: ConfigMap\n' }])).toContain('self-contained');
  });

  it('pins production-safe server settings', () => {
    expect(rules(edit('config.yaml', "ZTAB_RELEASE_ENABLED: 'false'", "ZTAB_RELEASE_ENABLED: 'true'"))).toContain('server-config');
    expect(rules(edit('config.yaml', "ZTAB_OWNER_ALLOW_REMOTE: 'false'", "ZTAB_OWNER_ALLOW_REMOTE: 'true'"))).toContain('server-config');
    expect(rules(edit('config.yaml', "ZTAB_BACKUP_KEEP: '7'", "ZTAB_BACKUP_KEEP: '7'\n  ZTAB_WS_AGENT_AUTH: device-proof"))).toContain('server-config');
  });

  it('keeps provider custody off the server and reaches providers only through the broker', () => {
    expect(rules(edit('config.yaml', 'ZTAB_GMAIL_ADAPTER: fake', 'ZTAB_GMAIL_ADAPTER: real'))).toContain('custody');
    expect(rules(edit('config.yaml', 'ZTAB_DRIVE_ADAPTER: fake', 'ZTAB_DRIVE_ADAPTER: real'))).toContain('custody');
    expect(rules(edit('config.yaml', 'ZTAB_HTTP_ADAPTER: fake', 'ZTAB_HTTP_ADAPTER: real'))).toContain('custody');
    expect(rules(edit('config.yaml', /\n {2}ZTAB_HTTP_ADAPTER: fake/u, ''))).toContain('custody');
    expect(rules(edit('config.yaml', /ZTAB_BROKER_URL: \S+/u, 'ZTAB_BROKER_URL: https://broker.example.com'))).toContain('custody');
    expect(rules(edit('config.yaml', /\n {2}ZTAB_BROKER_URL: \S+/u, ''))).toContain('custody');
    expect(rules(edit('config.yaml', "ZTAB_BACKUP_KEEP: '7'", "ZTAB_BACKUP_KEEP: '7'\n  GOOGLE_CLIENT_ID: placeholder"))).toContain('custody');
    expect(rules(edit('config.yaml', "ZTAB_BACKUP_KEEP: '7'", "ZTAB_BACKUP_KEEP: '7'\n  ZTAB_FAKE_HTTP_STATE_FILE: /data/fake.json"))).toContain('custody');
    const override = '          envFrom:\n            - configMapRef:\n                name: ztab-server-config\n            - secretRef:\n                name: ztab-server-env\n          ports:';
    expect(rules(edit('deployment.yaml', override, override.replace('          ports:', '          env:\n            - name: ZTAB_HTTP_ADAPTER\n              value: real\n          ports:')))).toContain('custody');
    expect(
      rules(edit(secretContractFile, '        property: ZTAB_MASTER_KEY\n', '        property: ZTAB_MASTER_KEY\n    - secretKey: GOOGLE_CLIENT_SECRET\n      remoteRef:\n        key: "${SERVER_ENV_REMOTE_KEY}"\n        property: GOOGLE_CLIENT_SECRET\n')),
    ).toContain('custody');
  });

  it('forbids broad, address-based or unlisted egress and lets each pod reach only its own peers', () => {
    const broad = '    - to:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n      ports:\n        - protocol: TCP\n          port: 443\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: ztab-off-node-backup-egress';
    const marker = '---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: ztab-off-node-backup-egress';
    expect(rules(edit('network-policy.yaml', marker, broad))).toContain('egress');
    expect(rules(edit('network-policy.yaml', marker, broad.replace('0.0.0.0/0', '192.0.2.10/32')))).toContain('egress');
    expect(rules(edit('network-policy.yaml', marker, `    - ports:\n        - protocol: TCP\n          port: 443\n${marker}`))).toContain('egress');
    expect(rules(edit('network-policy.yaml', /port: 47320\n/u, 'port: 47320\n    - to:\n        - namespaceSelector: {}\n      ports:\n        - protocol: TCP\n          port: 443\n'))).toContain('egress');
    expect(rules(edit('network-policy.yaml', 'app.kubernetes.io/name: ztab-broker\n', 'app.kubernetes.io/name: ztab-egress-proxy\n'))).toContain('egress');
    expect(rules(edit('network-policy.yaml', /kubernetes\.io\/metadata\.name: ztab-egress\n(\s+podSelector:\n\s+matchLabels:\n\s+app\.kubernetes\.io\/name: ztab-egress-proxy)/u, 'kubernetes.io/metadata.name: ztab-broker\n$1'))).toContain('egress');
  });

  it('resolves names only through the filtering DNS and keeps each Secret with its own pod', () => {
    expect(rules(edit('deployment.yaml', 'dnsPolicy: None', 'dnsPolicy: ClusterFirst'))).toContain('filtering-dns');
    expect(rules(edit('backup-cronjob.yaml', /\n\s+dnsPolicy: None/u, ''))).toContain('filtering-dns');
    expect(rules(edit('backup-cronjob.yaml', 'secretName: ztab-off-node-backup', 'secretName: ztab-server-env'))).toContain('secret-readers');
    expect(rules(edit('deployment.yaml', '                name: ztab-server-env', '                name: ztab-off-node-backup'))).toContain('secret-readers');
  });

  it('documents the secret contract as references only, outside the rendered resources', () => {
    const contract = files.find((file) => file.name === secretContractFile);
    expect(contract?.text).toContain('kind: ExternalSecret');
    expect(contract?.text).not.toMatch(/^kind: Secret$/mu);
    expect(contract?.text).not.toMatch(/stringData|template:/u);
    const keys = [...(contract?.text ?? '').matchAll(/^\s+(?:key|name): "(.*)"$/gmu)].map((match) => match[1]);
    expect(keys.length).toBeGreaterThan(0);
    expect(keys.every((key) => /^\$\{[A-Z_]+\}$/u.test(key ?? ''))).toBe(true);
    expect(renderOverlay(files).text).not.toContain('ExternalSecret');
  });

  it('rewrites exactly the digest and source-commit lines when promoting', () => {
    const kustomization = files.find((file) => file.name === 'kustomization.yaml')?.text ?? '';
    const promoted = promoteKustomization(kustomization, promotedDigest, promotedCommit);
    expect(promoted.split('\n').filter((line, index) => line !== kustomization.split('\n')[index])).toEqual([
      `  zero-trust-ai-bridge/source-commit: '${promotedCommit}'`,
      `    digest: ${promotedDigest}`,
    ]);
    const candidate = files.map((file) => (file.name === 'kustomization.yaml' ? { ...file, text: promoted } : file));
    expect(validateOverlay(candidate, { requirePromoted: true, hygienePolicy })).toEqual([]);
    expect(() => promoteKustomization(kustomization, zeroDigest, promotedCommit)).toThrow(Prod1Failure);
    expect(() => promoteKustomization(kustomization, promotedDigest, zeroCommit)).toThrow(Prod1Failure);
    expect(() => promoteKustomization(kustomization, 'sha256:abc', promotedCommit)).toThrow(Prod1Failure);
  });

  it.skipIf(kubectl === null)('renders identically under kubectl kustomize', () => {
    const output = spawnSync(kubectl ?? kubectlBinary, ['kustomize', overlayDir], { encoding: 'utf8' });
    expect(output.status).toBe(0);
    const documents = output.stdout.split(/^---$/mu).map((document): unknown => parse(document));
    const kinds = documents.map((document) => (typeof document === 'object' && document !== null && 'kind' in document ? document.kind : null));
    expect(kinds.sort()).toEqual(renderOverlay(files).documents.map((document) => document.kind).sort());
    expect([...output.stdout.matchAll(/image: (\S+)/gu)].map((match) => match[1])).toEqual(
      [...renderOverlay(files).text.matchAll(/image: (\S+)/gu)].map((match) => match[1]),
    );
    expect(output.stdout).not.toMatch(/^kind: Secret$/mu);
  });
});
