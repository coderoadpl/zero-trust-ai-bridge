import { Fragment, useEffect, useState, type ReactNode } from 'react';
import { z } from 'zod';

import type { CredentialsListOutput, ProjectGetOutput } from '#core/contract/index.js';
import type { AppError, Result } from '#core/domain/index.js';

import { httpCallOf, isWrite, nothingChanged, type OperationRecord } from './operation-text.js';
import { appHref } from './paths.js';
import { AgentNote, BackLink, errorPanel, formatDay, formatTime, projectHref, TechnicalDetails, type AsyncState } from './shared.js';

export type CallViewApi = {
  projectGet: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  credentialsList: (signal?: AbortSignal) => Promise<Result<CredentialsListOutput, AppError>>;
};

const headersSchema = z.record(z.string(), z.string());

const callResultSchema = z.looseObject({
  request: z.looseObject({ method: z.string(), url: z.string(), headers: headersSchema }),
  response: z.looseObject({
    status: z.number().int(),
    headers: headersSchema,
    body: z.union([z.looseObject({ encoding: z.literal('json'), value: z.unknown() }), z.looseObject({ encoding: z.literal('text'), value: z.string() })]).nullable(),
    bodyOmitted: z.looseObject({ reason: z.string(), bytesRead: z.number() }).nullable(),
  }),
  egress: z.looseObject({ durationMs: z.number() }),
});

type CallResult = z.output<typeof callResultSchema>;

const callInputSchema = z.looseObject({
  query: z.array(z.tuple([z.string(), z.string()])).optional(),
  headers: headersSchema.optional(),
  body: z.unknown().optional(),
});

const omissionReasons: Readonly<Record<string, string>> = {
  too_large: 'it was too large to keep',
  unsupported_type: 'its content type is not kept',
  unsupported_encoding: 'its encoding is not supported',
};

let openedFromLog: string | null = null;

export const markOpenedFromLog = (callId: string): void => {
  openedFromLog = callId;
};

const backToLog = (callId: string, navigate: (to: string) => void): void => {
  if (openedFromLog === callId) {
    openedFromLog = null;
    window.history.back();
    return;
  }
  navigate('/calls');
};

const pairText = (pairs: readonly (readonly [string, string])[], separator: string): string => pairs.map(([name, value]) => `${name}${separator}${value}`).join('\n');

const runningStatuses: ReadonlySet<string> = new Set(['draft', 'proposed', 'submitted', 'approved', 'partially_approved', 'executing']);

export type CallTone = 'ok' | 'refused' | 'failed' | 'waiting';

export const callOutcome = (status: string, upstreamStatus: number | null): { words: string; tone: CallTone } => {
  if (upstreamStatus === null && runningStatuses.has(status)) return { words: 'Still running', tone: 'waiting' };
  if (status === 'failed' || status === 'cancelled' || status === 'expired' || upstreamStatus === null) return { words: 'Failed', tone: 'failed' };
  if (upstreamStatus >= 500) return { words: 'Host error', tone: 'refused' };
  if (upstreamStatus >= 400) return { words: 'Refused by host', tone: 'refused' };
  return { words: 'Succeeded', tone: 'ok' };
};

const SecretsLink = ({ navigate, children }: { navigate: (to: string) => void; children: ReactNode }) => (
  <a
    href={appHref('/secrets')}
    onClick={(event) => {
      event.preventDefault();
      navigate('/secrets');
    }}
  >
    {children}
  </a>
);

export const RecoveryLine = (
  props: { kind: 'refused'; secretRef: string; navigate: (to: string) => void } | { kind: 'unreachable'; host: string; navigate?: (to: string) => void },
) =>
  props.kind === 'refused' ? (
    <p className="recovery-line">
      The host did not accept the secret {props.secretRef}. <SecretsLink navigate={props.navigate}>Replace it in Secrets →</SecretsLink>
    </p>
  ) : (
    <p className="recovery-line">The bridge could not reach {props.host}. Check that the host is up.</p>
  );

const PartsBox = ({ parts, label, summary, trusted = false }: { parts: readonly (readonly [string, ReactNode])[]; label: string; summary: string; trusted?: boolean }) =>
  parts.length === 0 ? null : (
    <details className={trusted ? 'bridge-sent' : 'untrusted'} aria-label={label} open>
      <summary>{summary}</summary>
      {parts.map(([name, value]) => (
        <div key={name}>
          <strong>{name}</strong>
          <pre>{value}</pre>
        </div>
      ))}
    </details>
  );

const AgentMark = ({ children }: { children: ReactNode }) => (
  <span className="untrusted-name inline-untrusted" data-untrusted="true" title="Chosen by the agent">
    {children}
  </span>
);

const originOf = (url: string): string => {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
};

const splitOrigin = (url: string): { origin: string; rest: string } => {
  const origin = originOf(url);
  return origin !== '' && url.startsWith(origin) ? { origin, rest: url.slice(origin.length) } : { origin: '', rest: url };
};

const AgentParts = ({ operation }: { operation: OperationRecord }) => {
  const input = callInputSchema.safeParse(operation.input).data;
  const parts = [
    ...(input?.query === undefined || input.query.length === 0 ? [] : [['Query', pairText(input.query, '=')] as const]),
    ...(input?.headers === undefined || Object.keys(input.headers).length === 0 ? [] : [['Headers', pairText(Object.entries(input.headers), ': ')] as const]),
    ...(input?.body === undefined ? [] : [['Body', JSON.stringify(input.body, null, 2)] as const]),
  ];
  return <PartsBox parts={parts} label="Untrusted agent text" summary="Asked by the agent (not verified)" />;
};

const SentParts = ({ result, operation }: { result: CallResult; operation: OperationRecord }) => {
  const agentHeaders = new Set(Object.keys(callInputSchema.safeParse(operation.input).data?.headers ?? {}).map((name) => name.toLowerCase()));
  const { origin, rest } = splitOrigin(result.request.url);
  const url = (
    <>
      {result.request.method} {origin}
      {rest === '' ? null : <AgentMark>{rest}</AgentMark>}
    </>
  );
  const headers = Object.entries(result.request.headers).map(([name, value], index) => (
    <Fragment key={name}>
      {index === 0 ? null : '\n'}
      {name}: {agentHeaders.has(name.toLowerCase()) ? <AgentMark>{value}</AgentMark> : value}
    </Fragment>
  ));
  return (
    <PartsBox
      parts={[
        ['URL as sent', url],
        ['Headers as sent, secret masked', headers],
      ]}
      label="Sent by the bridge"
      summary="Sent by the bridge"
      trusted
    />
  );
};

const ResponseView = ({ result }: { result: CallResult }) => {
  const { response } = result;
  const body = response.body === null ? null : response.body.encoding === 'json' ? JSON.stringify(response.body.value, null, 2) : response.body.value;
  const headers = Object.entries(response.headers);
  return (
    <section className="call-section" aria-label="Response">
      <h2>Response</h2>
      <dl className="project-origin">
        <div>
          <dt>Took</dt>
          <dd>{result.egress.durationMs} ms</dd>
        </div>
      </dl>
      {response.bodyOmitted === null ? null : (
        <p className="muted">
          The body was not kept: {omissionReasons[response.bodyOmitted.reason] ?? response.bodyOmitted.reason} ({response.bodyOmitted.bytesRead} bytes read).
        </p>
      )}
      {headers.length === 0 && body === null ? null : (
        <details className="untrusted" aria-label="Response from the host" open>
          <summary>Sent back by the host (not verified)</summary>
          {headers.length === 0 ? null : (
            <div>
              <strong>Headers</strong>
              <pre>{pairText(headers, ': ')}</pre>
            </div>
          )}
          {body === null ? null : (
            <div>
              <strong>Body, with secrets removed</strong>
              <pre>{body}</pre>
            </div>
          )}
        </details>
      )}
    </section>
  );
};

const whenText = (at: string | null): string => (at === null ? 'not set' : `${formatDay(at)} at ${formatTime(at)}`);

interface CallData {
  detail: ProjectGetOutput;
  credentials: CredentialsListOutput;
}

const calledRecord = (detail: ProjectGetOutput, record: string | null): OperationRecord | null =>
  detail.operations.find((operation) => isWrite(operation) && (record === null || operation.id === record)) ?? null;

export const CallView = ({ client, id, record, navigate }: { client: CallViewApi; id: string; record: string | null; navigate: (to: string) => void }) => {
  const [state, setState] = useState<AsyncState<CallData>>({ kind: 'loading' });

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: 'loading' });
    void Promise.all([client.projectGet(id, controller.signal), client.credentialsList(controller.signal)]).then(([detail, credentials]) => {
      if (controller.signal.aborted) return;
      if (!detail.ok) {
        setState({ kind: 'error', error: detail.error });
        return;
      }
      setState({ kind: 'ready', value: { detail: detail.value, credentials: credentials.ok ? credentials.value : [] } });
    });
    return () => {
      controller.abort();
    };
  }, [client, id]);

  const data = state.kind === 'ready' ? state.value : null;
  const operation = data === null ? null : calledRecord(data.detail, record);
  const approved = data !== null && data.detail.project.boundExecutionMode !== 'auto';
  const call = operation === null ? null : httpCallOf(operation);
  const result = operation === null ? null : (callResultSchema.safeParse(operation.result).data ?? null);
  const outcome = operation === null ? null : callOutcome(operation.status, result?.response.status ?? null);

  return (
    <section className="content detail call-view">
      {approved ? (
        <BackLink
          label="Request"
          onBack={() => {
            navigate(projectHref(id));
          }}
        />
      ) : (
        <BackLink
          label="Call log"
          onBack={() => {
            backToLog(id, navigate);
          }}
        />
      )}
      {state.kind === 'loading' ? <div className="notice loading">Loading call…</div> : null}
      {state.kind === 'error' ? errorPanel(state.error) : null}
      {data === null || operation === null || call === null || outcome === null ? (
        state.kind === 'ready' ? <div className="notice empty">This record is not a call.</div> : null
      ) : (
        <>
          <div className="detail-heading">
            <p className="eyebrow">Call</p>
            <h1 className={`call-outcome-${outcome.tone}`}>
              {outcome.words}
              {result === null ? '' : ` · HTTP ${String(result.response.status)}`}
            </h1>
            <p className="call-target-line">
              <span>
                {call.method} {call.host}
              </span>
              <span className="untrusted-name inline-untrusted" data-untrusted="true" title="Path chosen by the agent">
                {call.path}
              </span>
            </p>
            <dl className="project-origin">
              <div>
                <dt>When</dt>
                <dd>{whenText(operation.finishedAt ?? operation.startedAt ?? data.detail.project.submittedAt)}</dd>
              </div>
              <div>
                <dt>Agent</dt>
                <dd>{data.credentials.find((credential) => credential.id === data.detail.project.credentialId)?.name ?? 'unknown agent'}</dd>
              </div>
              <div>
                <dt>Secret</dt>
                <dd>
                  <SecretsLink navigate={navigate}>
                    {call.pool}/{call.secret}
                  </SecretsLink>
                </dd>
              </div>
            </dl>
            {result !== null && (result.response.status === 401 || result.response.status === 403) ? (
              <RecoveryLine kind="refused" secretRef={`${call.pool}/${call.secret}`} navigate={navigate} />
            ) : null}
            {operation.error?.message === 'Could not connect to the host' ? <RecoveryLine kind="unreachable" host={call.host} /> : null}
          </div>
          <AgentNote note={data.detail.project.note} />
          {operation.error === null ? null : (
            <p className="operation-error">
              {operation.error.message}.{nothingChanged(operation) ? ' The request never left the bridge, so nothing reached the host.' : ''}
            </p>
          )}
          <section className="call-section" aria-label="Request">
            <h2>Request</h2>
            <AgentParts operation={operation} />
            {result === null ? null : <SentParts result={result} operation={operation} />}
          </section>
          {result === null ? null : <ResponseView result={result} />}
          <TechnicalDetails
            items={[
              ['Call ID', data.detail.project.id],
              ['Operation record', operation.id],
              ...(operation.preStateHash === null ? [] : [['Pre-state', operation.preStateHash] as const]),
            ]}
          />
        </>
      )}
    </section>
  );
};
