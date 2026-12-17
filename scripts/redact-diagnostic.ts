const patterns = [
  /ztabo_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}/giu,
  /ztab_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}/giu,
  /ztabs_[A-Za-z0-9_-]{43}/gu,
  /Bearer\s+[A-Za-z0-9._~-]+/giu,
];

export const redactDiagnostic = (value: string): string =>
  patterns.reduce((redacted, pattern) => redacted.replace(pattern, '[REDACTED]'), value);
