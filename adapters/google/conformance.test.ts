import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { AppError, JsonObject, JsonValue, Result } from '#core/domain/index.js';

import { createGmailClient } from './client.js';
import { GMAIL_FIXTURE_IDS } from './fake/fixtures.js';
import { createFakeGmailProvider } from './fake/gmail.js';
import { GmailStub } from './fake/stub-server.js';
import type { GmailApiPort } from './gmail-api.js';

type PortMethod = {
  [Method in keyof GmailApiPort]: GmailApiPort[Method] extends (input: JsonObject) => Promise<Result<JsonValue, AppError>>
    ? Method
    : never;
}[keyof GmailApiPort];

const compose = { to: ['friend@example.com'], subject: 'Hello', body: 'Body text' };

const cases: Readonly<Record<PortMethod, { real: JsonObject; fake: JsonObject }>> = {
  listLabels: { real: {}, fake: {} },
  createLabel: { real: { name: 'newsletter' }, fake: { name: 'newsletter' } },
  getLabel: { real: { id: GMAIL_FIXTURE_IDS.labelId }, fake: { id: 'Label_6' } },
  deleteLabel: { real: { id: GMAIL_FIXTURE_IDS.labelId }, fake: { id: 'Label_6' } },
  listMessages: { real: { maxResults: 2 }, fake: { maxResults: 2 } },
  getMessage: { real: { id: GMAIL_FIXTURE_IDS.messageId }, fake: { id: 'msg-2' } },
  getThread: { real: { id: GMAIL_FIXTURE_IDS.threadId }, fake: { id: 'thr-1' } },
  modifyMessage: {
    real: { id: GMAIL_FIXTURE_IDS.messageId, addLabelIds: [GMAIL_FIXTURE_IDS.labelId] },
    fake: { id: 'msg-2', addLabelIds: ['X'] },
  },
  modifyThread: {
    real: { id: GMAIL_FIXTURE_IDS.threadId, addLabelIds: [GMAIL_FIXTURE_IDS.labelId] },
    fake: { id: 'thr-1', addLabelIds: ['X'] },
  },
  createDraft: { real: compose, fake: compose },
  getDraft: { real: { id: GMAIL_FIXTURE_IDS.draftId }, fake: { id: 'draft-1' } },
  deleteDraft: { real: { id: GMAIL_FIXTURE_IDS.draftId }, fake: { id: 'draft-1' } },
  sendMessage: { real: compose, fake: compose },
  trashMessage: { real: { id: GMAIL_FIXTURE_IDS.messageId }, fake: { id: 'msg-2' } },
  untrashMessage: { real: { id: GMAIL_FIXTURE_IDS.messageId }, fake: { id: 'msg-2' } },
};

const isPortMethod = (key: string): key is PortMethod => Object.hasOwn(cases, key);

const keyPaths = (value: JsonValue, prefix: string): readonly string[] => {
  if (typeof value !== 'object' || value === null) return [];
  const entries: readonly [string, JsonValue][] = Object.entries(value);
  return Array.isArray(value)
    ? entries.flatMap(([, item]) => keyPaths(item, `${prefix}[]`))
    : entries.flatMap(([key, item]) => [`${prefix}.${key}`, ...keyPaths(item, `${prefix}.${key}`)]);
};

const shapeOf = (result: Result<JsonValue, AppError>, label: string): readonly string[] => {
  if (!result.ok) throw new Error(`${label} failed: ${result.error.code} ${result.error.message}`);
  return [...new Set(keyPaths(result.value, ''))].sort((left, right) => left.localeCompare(right));
};

let stub: GmailStub;
let real: GmailApiPort;

beforeEach(async () => {
  stub = new GmailStub();
  await stub.start();
  real = await createGmailClient({
    accessToken: 'ya29.stub-access-token',
    retry: { attempts: 1, waitBeforeRetry: () => Promise.resolve() },
    rootUrl: stub.rootUrl,
  });
});

afterEach(async () => {
  await stub.stop();
});

describe('FakeGmailProvider conformance', () => {
  it('answers every port method with the key set the real client returns', async () => {
    const fake = createFakeGmailProvider();
    for (const method of Object.keys(cases).filter(isPortMethod)) {
      const inputs = cases[method];
      const realShape = shapeOf(await real[method](inputs.real), `real ${method}`);
      const fakeShape = shapeOf(await fake[method](inputs.fake), `fake ${method}`);
      expect({ method, shape: fakeShape }).toEqual({ method, shape: realShape });
    }
  });
});
