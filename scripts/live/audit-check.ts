import { z } from 'zod';

const eventSchema = z.object({
  action: z.string(),
  callKind: z.string().nullable(),
  subject: z.object({ connectionId: z.string().optional() }).loose(),
  payload: z.object({ request: z.object({ method: z.string(), id: z.string().optional(), fileId: z.string().optional(), parentId: z.string().optional(), newParentId: z.string().optional(), threadId: z.string().optional(), name: z.string().optional(), mimeType: z.string().optional(), parents: z.string().array().optional(), addParents: z.string().array().optional(), removeParents: z.string().array().optional() }).loose() }).loose().nullable(),
});

const writeMethods = new Set([
  'labels.create', 'labels.delete', 'drafts.create', 'drafts.delete', 'messages.send',
  'messages.modify', 'messages.trash', 'messages.untrash', 'threads.modify',
  'files.create', 'files.copy', 'files.update', 'files.updateMetadata', 'revisions.update',
]);

export const auditContainment = (
  events: readonly unknown[],
  createdIds: ReadonlySet<string>,
  connectionIds: ReadonlySet<string>,
): string[] => {
  const violations: string[] = [];
  for (const raw of events) {
    const header = z.object({ action: z.string(), callKind: z.string().nullable() }).safeParse(raw);
    if (!header.success) {
      violations.push('Malformed audit event');
      continue;
    }
    if (header.data.action !== 'google.call' || (header.data.callKind !== 'execute' && header.data.callKind !== 'undo')) continue;
    const parsed = eventSchema.safeParse(raw);
    if (!parsed.success) {
      violations.push('Malformed audit event');
      continue;
    }
    const event = parsed.data;
    const request = event.payload?.request;
    if (request === undefined || !writeMethods.has(request.method)) continue;
    if (event.subject.connectionId === undefined || !connectionIds.has(event.subject.connectionId)) {
      violations.push('Write used a foreign connection');
    }
    for (const field of ['id', 'fileId', 'parentId', 'newParentId', 'threadId'] as const) {
      const id = request[field];
      if (id !== undefined && !createdIds.has(id) && id !== 'root') violations.push(`Write targeted an unknown ${field} via ${request.method}`);
    }
    const bootstrap = request.method === 'files.create' && request.name === 'ztab-live-test' && request.mimeType === 'application/vnd.google-apps.folder';
    if (!bootstrap) {
      for (const id of [...(request.parents ?? []), ...(request.addParents ?? []), ...(request.removeParents ?? [])]) {
        if (!createdIds.has(id)) violations.push('Write targeted an unknown parent');
      }
    }
  }
  return violations.slice(0, 10);
};
