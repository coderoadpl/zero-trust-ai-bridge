import { z } from 'zod';

import {
  err,
  ok,
  undoFailed,
  type AppError,
  type JsonObject,
  type Result,
} from '#core/domain/index.js';
import { gmailLabelsCreateMeta } from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { googleCall, jsonInput, parsedOrValidation, previewOf, unexpectedProviderShape } from './common.js';

const labelListSchema = z.object({ labels: z.object({ id: z.string(), name: z.string() }).array() });

const labelStateSchema = z.object({ id: z.string(), name: z.string(), messagesTotal: z.number().optional() });

const createdLabelSchema = z.object({ id: z.string(), name: z.string() });

type LabelIdentity = { id: string; name: string };

const parsedInput = (input: JsonObject) =>
  parsedOrValidation(gmailLabelsCreateMeta.input.safeParse(input), 'Invalid gmail.labels.create input');

const labelSnapshot = async (
  ctx: ProviderCtx,
  callKind: 'capture' | 'preview',
): Promise<Result<readonly LabelIdentity[], AppError>> => {
  const labels = await googleCall(ctx, { callKind, method: 'labels.list', idempotent: true }, {}, (api) =>
    api.listLabels({}),
  );
  if (!labels.ok) return labels;
  const parsed = labelListSchema.safeParse(labels.value);
  if (!parsed.success) return err(unexpectedProviderShape('Gmail label list is invalid'));
  const identities = parsed.data.labels.map((label) => ({ id: label.id, name: label.name }));
  return ok([...identities].sort((left, right) => left.id.localeCompare(right.id)));
};

const namedLabels = (labels: readonly LabelIdentity[], name: string): readonly LabelIdentity[] =>
  labels.filter((label) => label.name === name);

const currentLabel = async (ctx: ProviderCtx, id: string): Promise<Result<z.infer<typeof labelStateSchema>, AppError>> => {
  const current = await googleCall(ctx, { callKind: 'undo', method: 'labels.get', idempotent: true }, { id }, (api) =>
    api.getLabel({ id }),
  );
  if (!current.ok) {
    return current.error.code === 'not_found'
      ? err(undoFailed(`Label ${id} no longer exists`, { guard: 'exists' }))
      : current;
  }
  const state = labelStateSchema.safeParse(current.value);
  return state.success ? ok(state.data) : err(unexpectedProviderShape('Gmail label state is invalid'));
};

export const gmailLabelsCreateHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailLabelsCreateMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.name] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const snapshot = await labelSnapshot(ctx, 'capture');
    // why: anchoring on the whole mailbox would flap on any unrelated label edit, including one made by an earlier item of the same project
    return snapshot.ok
      ? ok({ name: parsed.value.name, existing: [...namedLabels(snapshot.value, parsed.value.name)] })
      : snapshot;
  },
  execute: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    const created = await googleCall(
      ctx,
      { callKind: 'execute', method: 'labels.create', idempotent: gmailLabelsCreateMeta.idempotent },
      request,
      (api) => api.createLabel(request),
    );
    if (!created.ok) return created;
    const label = createdLabelSchema.safeParse(created.value);
    return label.success
      ? ok({ id: label.data.id, name: label.data.name })
      : err(unexpectedProviderShape('Gmail label result is invalid'));
  },
  undo: async (ctx, _pre, result) => {
    const created = createdLabelSchema.safeParse(result);
    if (!created.success) return err(unexpectedProviderShape('Stored label result is invalid'));
    const current = await currentLabel(ctx, created.data.id);
    if (!current.ok) return current;
    if (current.value.name !== created.data.name) {
      return err(undoFailed(`Label ${created.data.id} was renamed since creation`, { guard: 'name' }));
    }
    const { messagesTotal } = current.value;
    if (messagesTotal === undefined) {
      return err(
        undoFailed(`Gmail did not report how many messages label ${created.data.id} holds`, {
          guard: 'messagesTotal',
        }),
      );
    }
    if (messagesTotal !== 0) {
      return err(
        undoFailed(`Label ${created.data.id} has messages filed under it`, { guard: 'messagesTotal', messagesTotal }),
      );
    }
    return googleCall(
      ctx,
      { callKind: 'undo', method: 'labels.delete', idempotent: true },
      { id: created.data.id },
      (api) => api.deleteLabel({ id: created.data.id }),
    );
  },
  preview: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const snapshot = await labelSnapshot(ctx, 'preview');
    if (!snapshot.ok) return snapshot;
    const taken = namedLabels(snapshot.value, parsed.value.name);
    return previewOf(
      {
        kind: 'group',
        blocks: [
          {
            kind: 'resource',
            provider: 'gmail',
            id: ctx.connection.id,
            title: ctx.connection.label,
            subtitle: ctx.connection.accountEmail,
            meta: {},
          },
          { kind: 'count', label: 'Existing labels with this name', value: taken.length },
          { kind: 'count', label: 'Existing labels', value: snapshot.value.length },
        ],
      },
      [{ label: 'Label name', value: parsed.value.name }],
    );
  },
};
