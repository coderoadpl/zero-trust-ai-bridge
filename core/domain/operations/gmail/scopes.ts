export const GMAIL_SCOPE_COVERAGE: Readonly<Record<string, readonly string[]>> = {
  'https://www.googleapis.com/auth/gmail.modify': [
    'https://www.googleapis.com/auth/gmail.readonly',
    'https://www.googleapis.com/auth/gmail.metadata',
    'https://www.googleapis.com/auth/gmail.labels',
    'https://www.googleapis.com/auth/gmail.insert',
  ],
  'https://www.googleapis.com/auth/gmail.compose': ['https://www.googleapis.com/auth/gmail.send'],
};
