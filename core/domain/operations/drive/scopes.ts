export const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive';
export const DRIVE_READONLY_SCOPE = 'https://www.googleapis.com/auth/drive.readonly';

export const DRIVE_SCOPE_COVERAGE: Readonly<Record<string, readonly string[]>> = {
  [DRIVE_SCOPE]: [
    DRIVE_READONLY_SCOPE,
    'https://www.googleapis.com/auth/drive.file',
    'https://www.googleapis.com/auth/drive.metadata',
    'https://www.googleapis.com/auth/drive.metadata.readonly',
  ],
};
