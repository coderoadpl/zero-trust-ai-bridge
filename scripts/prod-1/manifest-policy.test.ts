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

const editIn = (base: readonly OverlayFile[], name: string, from: string | RegExp, to: string): OverlayFile[] =>
  base.map((file) => {
    if (file.name !== name) return file;
    const text = file.text.replace(from, to);
    if (text === file.text) throw new Error(`fixture edit did not apply to ${name}`);
    return { ...file, text };
  });

const edit = (name: string, from: string | RegExp, to: string): OverlayFile[] => editIn(files, name, from, to);

const withResource = (base: readonly OverlayFile[], extra: OverlayFile): OverlayFile[] => [
  ...editIn(base, 'kustomization.yaml', '  - backup-cronjob.yaml\n', `  - backup-cronjob.yaml\n  - ${extra.name}\n`),
  extra,
];

const overridesMap = (data: string): OverlayFile => ({
  name: 'overrides.yaml',
  text: `apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ztab-server-overrides\ndata:\n${data}`,
});

const serverEnvFrom = '          envFrom:\n            - configMapRef:\n                name: ztab-server-config\n            - secretRef:\n                name: ztab-server-env\n          ports:';
const serverEnvFromWith = (extra: string): string => serverEnvFrom.replace('          ports:', `${extra}          ports:`);
const backupEnv = '              env:\n                - name: NODE_USE_ENV_PROXY\n';
const backupEnvWith = (entry: string): string => `${backupEnv.replace('                - name: NODE_USE_ENV_PROXY\n', '')}${entry}                - name: NODE_USE_ENV_PROXY\n`;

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
    expect(images.length).toBe(4);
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
    expect(rules(edit('config.yaml', /ZTAB_BROKER_TOKEN_FILE: \S+/u, 'ZTAB_BROKER_TOKEN_FILE: /data/caller-token'))).toContain('server-config');
    expect(rules(edit('config.yaml', /\n {2}ZTAB_BROKER_TOKEN_FILE: \S+/u, ''))).toContain('server-config');
    expect(rules(edit('deployment.yaml', 'secretName: ztab-broker-caller', 'secretName: ztab-off-node-backup'))).toContain('secret-readers');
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

  it('resolves every Secret reference form on every container and volume against the workload grant', () => {
    const secretKeyRef = '                - name: LEAKED\n                  valueFrom:\n                    secretKeyRef:\n                      name: ztab-server-env\n                      key: ZTAB_MASTER_KEY\n';
    expect(rules(edit('backup-cronjob.yaml', backupEnv, backupEnvWith(secretKeyRef)))).toEqual(['secret-readers']);
    const projected = '              projected:\n                defaultMode: 256\n                sources:\n                  - secret:\n                      name: ztab-server-env\n';
    expect(rules(edit('backup-cronjob.yaml', '              secret:\n                secretName: ztab-off-node-backup\n                defaultMode: 256\n', projected))).toEqual(['secret-readers']);
    const ephemeral = '      ephemeralContainers:\n        - name: debug\n          image: ztab-server\n          envFrom:\n            - secretRef:\n                name: ztab-off-node-backup\n';
    expect(rules(edit('deployment.yaml', '      initContainers:\n', `${ephemeral}      initContainers:\n`))).toContain('secret-readers');
    const vault = '                - name: LEAKED\n                  valueFrom:\n                    vaultSecretRef:\n                      name: ztab-server-env\n';
    expect(rules(edit('backup-cronjob.yaml', backupEnv, backupEnvWith(vault)))).toEqual(['reference-forms']);
    const tmpVolume = '            - name: tmp\n              emptyDir:';
    const csi = `            - name: store\n              csi:\n                driver: secrets-store.csi.k8s.io\n${tmpVolume}`;
    expect(rules(edit('backup-cronjob.yaml', tmpVolume, csi))).toEqual(['reference-forms']);
  });

  it('binds Secret readers to the workload inventory, not to a self-declared pod label', () => {
    const deployment = files.find((file) => file.name === 'deployment.yaml')?.text ?? '';
    const shadow = { name: 'shadow.yaml', text: deployment.replace('metadata:\n  name: ztab-server\n', 'metadata:\n  name: ztab-server-shadow\n') };
    const shadowRules = rules(withResource(files, shadow));
    expect(shadowRules).toEqual(expect.arrayContaining(['workload-inventory', 'secret-readers', 'config-refs']));
    expect(rules(edit('deployment.yaml', 'serviceAccountName: ztab-server', 'serviceAccountName: default'))).toEqual(['workload-inventory']);
    expect(rules(edit('deployment.yaml', '      serviceAccountName: ztab-server\n', ''))).toEqual(['workload-inventory']);
    const impersonating = editIn(
      edit('backup-cronjob.yaml', '            app.kubernetes.io/name: ztab-off-node-backup\n', '            app.kubernetes.io/name: ztab-server\n'),
      'backup-cronjob.yaml',
      'secretName: ztab-off-node-backup',
      'secretName: ztab-server-env',
    );
    expect(rules(impersonating)).toEqual(expect.arrayContaining(['workload-inventory', 'secret-readers']));
    expect(rules(edit('kustomization.yaml', '  - backup-cronjob.yaml\n', ''))).toEqual(expect.arrayContaining(['workload-inventory']));
  });

  it('refuses every resource kind outside the prod-1 allowlist, even one carrying a pod template', () => {
    const replicationController: OverlayFile = {
      name: 'replication-controller.yaml',
      text: [
        'apiVersion: v1',
        'kind: ReplicationController',
        'metadata:',
        '  name: ztab-off-node-backup',
        'spec:',
        '  replicas: 1',
        '  selector:',
        '    app.kubernetes.io/name: ztab-off-node-backup',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app.kubernetes.io/name: ztab-off-node-backup',
        '    spec:',
        '      serviceAccountName: ztab-off-node-backup',
        '      containers:',
        '        - name: reader',
        '          image: ztab-server',
        '          envFrom:',
        '            - secretRef:',
        '                name: ztab-server-env',
        '',
      ].join('\n'),
    };
    expect(rules(withResource(files, replicationController))).toEqual(expect.arrayContaining(['resource-kinds', 'workload-inventory', 'secret-readers']));
    expect(rules(edit('service.yaml', 'apiVersion: v1', 'apiVersion: example.com/v1'))).toEqual(['resource-kinds']);
  });

  it('holds every ExternalSecret in the contract to explicit keys and one Owner target per managed Secret', () => {
    expect(rules(edit(secretContractFile, '        property: ZTAB_MASTER_KEY\n', '        property: ZTAB_MASTER_KEY\n  dataFrom:\n    - extract:\n        key: "${SERVER_ENV_REMOTE_KEY}"\n'))).toEqual([
      'secret-contract',
    ]);
    const shadow = (creationPolicy: string): string =>
      [
        '',
        '---',
        'apiVersion: external-secrets.io/v1',
        'kind: ExternalSecret',
        'metadata:',
        '  name: ztab-server-env-extra',
        '  namespace: ztab',
        'spec:',
        '  secretStoreRef:',
        '    kind: ClusterSecretStore',
        '    name: "${OWNER_SECRET_STORE}"',
        '  target:',
        '    name: ztab-server-env',
        `    creationPolicy: ${creationPolicy}`,
        '    deletionPolicy: Retain',
        '  data:',
        '    - secretKey: ZTAB_MASTER_KEY',
        '      remoteRef:',
        '        key: "${SERVER_ENV_REMOTE_KEY}"',
        '        property: ZTAB_MASTER_KEY',
        '',
      ].join('\n');
    const appended = (text: string): OverlayFile[] => files.map((file) => (file.name === secretContractFile ? { ...file, text: `${file.text.trimEnd()}${text}` } : file));
    expect(rules(appended(shadow('Merge')))).toEqual(['secret-contract', 'secret-contract']);
    expect(rules(appended(shadow('Owner')))).toEqual(['secret-contract']);
    expect(rules(appended(shadow('Owner').replace('    name: ztab-server-env\n', '    name: ztab-extra\n')))).toEqual(['secret-contract']);
    expect(rules(edit(secretContractFile, 'creationPolicy: Owner\n    deletionPolicy: Retain\n  data:\n    - secretKey: config.json', 'creationPolicy: Merge\n    deletionPolicy: Retain\n  data:\n    - secretKey: config.json'))).toEqual(['secret-contract']);
    expect(rules(edit(secretContractFile, '    name: ztab-off-node-backup\n    creationPolicy', '    name: ztab-server-env\n    creationPolicy'))).toEqual(
      expect.arrayContaining(['secret-contract', 'custody']),
    );
    expect(rules(edit(secretContractFile, '    creationPolicy: Owner\n    deletionPolicy: Retain\n  data:\n    - secretKey: ZTAB_MASTER_KEY', '    creationPolicy: Owner\n    deletionPolicy: Retain\n    template:\n      data:\n        GOOGLE_CLIENT_SECRET: x\n  data:\n    - secretKey: ZTAB_MASTER_KEY'))).toEqual(['secret-contract']);
  });

  it('holds every ConfigMap and every resolved ConfigMap reference to the custody rules', () => {
    expect(rules(withResource(files, overridesMap('  ZTAB_HTTP_ADAPTER: real\n')))).toEqual(['custody']);
    expect(rules(withResource(files, overridesMap('  ZTAB_BROKER_URL: https://broker.example.com\n')))).toEqual(['custody']);
    expect(rules(withResource(files, overridesMap('  ZTAB_SERVICE_TOKEN: placeholder\n')))).toEqual(['no-secret-objects']);
    expect(rules(withResource(files, overridesMap('  GOOGLE_REFRESH: placeholder\n')))).toEqual(['custody']);
    expect(rules(withResource(files, { ...overridesMap('  A: b\n'), text: `${overridesMap('  A: b\n').text}binaryData:\n  blob: AA==\n` }))).toEqual(['no-secret-objects']);
    const attach = (data: string, extra: string): string[] =>
      rules(editIn(withResource(files, overridesMap(data)), 'deployment.yaml', serverEnvFrom, serverEnvFromWith(extra)));
    const secondEnvFrom = '            - configMapRef:\n                name: ztab-server-overrides\n';
    expect(attach('  ZTAB_HTTP_ADAPTER: real\n', secondEnvFrom)).toEqual(expect.arrayContaining(['custody', 'config-refs']));
    expect(attach('  ZTAB_BROKER_URL: https://broker.example.com\n', secondEnvFrom)).toEqual(expect.arrayContaining(['custody', 'config-refs']));
    const prefixed = '            - prefix: ZTAB_\n              configMapRef:\n                name: ztab-server-overrides\n';
    expect(attach('  HTTP_ADAPTER: real\n', prefixed)).toEqual(expect.arrayContaining(['custody', 'config-refs']));
    const keyRef = (variable: string, map: string, key: string): string =>
      `          env:\n            - name: ${variable}\n              valueFrom:\n                configMapKeyRef:\n                  name: ${map}\n                  key: ${key}\n`;
    expect(attach("  RELEASE: 'true'\n", keyRef('ZTAB_RELEASE_ENABLED', 'ztab-server-overrides', 'RELEASE'))).toEqual(
      expect.arrayContaining(['server-config', 'config-refs']),
    );
    expect(attach('  ADAPTER: real\n', keyRef('ZTAB_HTTP_ADAPTER', 'ztab-server-overrides', 'ADAPTER'))).toEqual(expect.arrayContaining(['custody', 'config-refs']));
    expect(rules(edit('deployment.yaml', serverEnvFrom, serverEnvFromWith(keyRef('ZTAB_RELEASE_ENABLED', 'ztab-server-config', 'ZTAB_OWNER_ALLOW_REMOTE'))))).toEqual([]);
    expect(rules(edit('deployment.yaml', serverEnvFrom, serverEnvFromWith(keyRef('ZTAB_LOG_LEVEL', 'ztab-server-config', 'ABSENT'))))).toEqual(['config-refs']);
    expect(rules(edit('deployment.yaml', serverEnvFrom, serverEnvFromWith(keyRef('ZTAB_LOG_LEVEL', 'unknown-config', 'ANY'))))).toEqual(['config-refs', 'config-refs', 'config-refs']);
    expect(rules(edit('deployment.yaml', serverEnvFrom, serverEnvFromWith("          env:\n            - name: ZTAB_RELEASE_ENABLED\n              value: 'true'\n")))).toEqual(['server-config']);
    expect(rules(edit('backup-cronjob.yaml', backupEnv, backupEnvWith('                - name: ZTAB_GMAIL_ADAPTER_X\n                  value: real\n')))).toEqual([]);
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
