import type { JsonValue } from '#core/domain/canonical-json.ts';
import type { AppError } from '#core/domain/errors.ts';
import type { Result } from '#core/domain/result.ts';
import type { Secret } from '#core/domain/secret.ts';

export type HttpMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export type NameValuePairs = readonly (readonly [string, string])[];

type PreparedRequestBody =
  | { kind: 'json'; value: JsonValue }
  | { kind: 'text'; value: string; contentType: string }
  | { kind: 'form'; fields: NameValuePairs };

export interface PreparedRequest {
  configVersion: number;
  method: HttpMethod;
  scheme: 'https' | 'http';
  host: string;
  port: number;
  path: string;
  query: NameValuePairs;
  headers: NameValuePairs;
  body: PreparedRequestBody | null;
}

interface EgressVersionSelection {
  approvedAt: string;
  nowIso: string;
}

interface EgressTarget {
  secretId: string;
  versionAsOf?: EgressVersionSelection | undefined;
}

export interface EgressRequestRecord {
  method: HttpMethod;
  url: string;
  headers: Readonly<Record<string, string>>;
}

export type EgressResponseBody = { encoding: 'json'; value: JsonValue } | { encoding: 'text'; value: string };

export interface EgressBodyOmitted {
  reason: 'too_large' | 'unsupported_type' | 'unsupported_encoding';
  bytesRead: number;
}

export interface EgressResponse {
  status: number;
  headers: Readonly<Record<string, string>>;
  body: EgressResponseBody | null;
  bodyOmitted: EgressBodyOmitted | null;
  scrubbed: number;
}

export interface EgressConnection {
  address: string;
  port: number;
  tls: string | null;
  durationMs: number;
}

interface EgressSecretUse {
  id: string;
  version: number;
  configVersion: number;
  approvalPolicy: Secret['approvalPolicy'];
}

export interface EgressCallResult {
  secret: EgressSecretUse;
  request: EgressRequestRecord;
  response: EgressResponse;
  egress: EgressConnection;
}

export interface EgressCallRecord {
  secretId: string;
  secret: EgressSecretUse | null;
  request: EgressRequestRecord | null;
  response: EgressResponse | null;
  egress: EgressConnection | null;
  requestSent: boolean;
}

export interface EgressCall {
  outcome: Result<EgressCallResult, AppError>;
  record: EgressCallRecord;
}

export interface EgressPort {
  send: (prepared: PreparedRequest, target: EgressTarget) => Promise<EgressCall>;
}
