import { describe, expect, it } from 'vitest';

import { builtImageReference, completedKanikoDigest, createdBuildUid } from './kaniko-image.ts';

const uid = 'e7294fb6-181d-4c29-83d0-77b442665681';
const digest = `sha256:${'d'.repeat(64)}`;
const pod = (message: string, exitCode = 0, ownerUid = uid) => JSON.stringify({
  metadata: { name: 'fresh-pod', ownerReferences: [{ kind: 'Job', uid: ownerUid, name: 'fresh', controller: true }] },
  status: { phase: 'Succeeded', containerStatuses: [{ name: 'kaniko', state: { terminated: { exitCode, message } } }] },
});

describe('trusted Kaniko image results', () => {
  it('uses the digest from the created Job’s successful Kaniko container for both registries', () => {
    const result = createdBuildUid(JSON.stringify({ metadata: { name: 'fresh', uid } }), 'fresh');
    const built = completedKanikoDigest(pod(digest), 'fresh', result, 'fresh-pod');
    for (const repository of ['localhost:30510/ztab/server', 'localhost:30517/ztab-zk/control-plane-v7']) {
      expect(builtImageReference(repository, built)).toBe(`${repository}@${digest}`);
      expect(() => builtImageReference(repository, 'existing-tag')).toThrow();
    }
  });

  it('refuses another Job, another pod, a failed build or a missing digest rather than reusing a tag', () => {
    expect(() => completedKanikoDigest(pod(digest, 0, 'old-uid'), 'fresh', uid, 'fresh-pod')).toThrow();
    expect(() => completedKanikoDigest(pod(digest), 'fresh', uid, 'different-pod')).toThrow();
    expect(() => completedKanikoDigest(pod(digest, 1), 'fresh', uid, 'fresh-pod')).toThrow();
    expect(() => completedKanikoDigest(pod(''), 'fresh', uid, 'fresh-pod')).toThrow();
    expect(() => createdBuildUid(JSON.stringify({ metadata: { name: 'stale', uid } }), 'fresh')).toThrow();
  });
});
