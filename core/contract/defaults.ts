export const DEFAULT_API_PORT = 47_310;
export const DEFAULT_WEB_PORT = 47_380;
export const DEFAULT_API_URL = `http://127.0.0.1:${String(DEFAULT_API_PORT)}`;
export const OWNER_LISTENER_HOST = '127.0.0.1';
export const OWNER_LISTENER_PORT = 47_311;
export const OWNER_LISTENER_URL = `http://${OWNER_LISTENER_HOST}:${String(OWNER_LISTENER_PORT)}`;
export const DEFAULT_CREDENTIAL_RATE_LIMIT = {
  requestsPerMinute: 600,
  googleCallsPerMinute: 1_200,
  googleCallsPerDay: 20_000,
} as const;
export const CONNECT_FLOW_TTL_MINUTES = 10;
export const CONNECT_REDIRECT_PORT_RANGE = { min: 47_000, max: 47_999 } as const;
export const CONNECT_REDIRECT_PATH = '/callback';
export const DEFAULT_DRIVE_MAX_CONTENT_BYTES = 5 * 1024 * 1024;
export const DEFAULT_DRIVE_PREVIEW_MAX_CHARS = 20_000;
