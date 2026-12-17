import { z } from 'zod';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const kanikoPod = z.object({
  metadata: z.object({
    name: z.string(), ownerReferences: z.array(z.object({ kind: z.string(), uid: z.string(), name: z.string(), controller: z.boolean().optional() })),
  }),
  status: z.object({
    phase: z.literal('Succeeded'),
    containerStatuses: z.array(z.object({
      name: z.string(), state: z.object({ terminated: z.object({ exitCode: z.int(), message: z.string() }).optional() }),
    })),
  }),
});

export const createdBuildUid = (result: string, job: string) =>
  z.object({ metadata: z.object({ name: z.literal(job), uid: z.uuid() }) }).parse(JSON.parse(result)).metadata.uid;

export const completedKanikoDigest = (result: string, job: string, uid: string, pod: string) => {
  const { metadata, status } = kanikoPod.parse(JSON.parse(result));
  const owned = metadata.name === pod && metadata.ownerReferences.some((owner) =>
    owner.controller === true && owner.kind === 'Job' && owner.name === job && owner.uid === uid);
  const build = status.containerStatuses.find(({ name }) => name === 'kaniko')?.state.terminated;
  if (!owned || build?.exitCode !== 0) throw new Error('Kaniko digest refused: build pod is not the successful Job result');
  return digest.parse(build.message.trim());
};

export const builtImageReference = (repository: string, value: string) => `${repository}@${digest.parse(value)}`;
