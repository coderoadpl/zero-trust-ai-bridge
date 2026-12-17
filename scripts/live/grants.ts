export interface CredentialSpec {
  name: string;
  mode: 'approval' | 'auto';
  wholeDrive?: boolean;
  operations: readonly string[];
  constraints: readonly string[];
}

const exact = (operation: string, path: string, value: string): string => `${operation}:${path}=${value}`;
const within = (operation: string, path: string, root: string): string => `${operation}:${path}!:within=${root}`;
const oneOf = (operation: string, path: string, values: readonly string[]): string =>
  `${operation}:${path}=${values.length === 1 ? `${values[0] ?? ''}|${values[0] ?? ''}` : values.join('|')}`;

export const gmailCreator = (email: string): CredentialSpec => ({
  name: 'ztab-live-gmail-1', mode: 'approval',
  operations: ['gmail.labels.create', 'gmail.drafts.create', 'gmail.messages.send'],
  constraints: [
    exact('gmail.labels.create', 'name', 'ztab-live-test'),
    exact('gmail.drafts.create', 'to', email),
    'gmail.drafts.create:subject~=\\[ztab-live-test\\] .+',
    exact('gmail.messages.send', 'to', email),
    'gmail.messages.send:subject~=\\[ztab-live-test\\] .+',
  ],
});

export const gmailWorker = (email: string, labelId: string, messageIds: readonly string[], threadIds: readonly string[]): CredentialSpec => ({
  name: 'ztab-live-gmail-2', mode: 'approval',
  operations: [
    'gmail.messages.get', 'gmail.threads.get', 'gmail.messages.list', 'gmail.messages.modify',
    'gmail.threads.modify', 'gmail.messages.trash', 'gmail.messages.untrash', 'gmail.drafts.create',
  ],
  constraints: [
    ...['gmail.messages.get', 'gmail.messages.modify', 'gmail.messages.trash', 'gmail.messages.untrash']
      .map((operation) => oneOf(operation, 'id', messageIds)),
    ...['gmail.threads.get', 'gmail.threads.modify', 'gmail.drafts.create']
      .map((operation) => oneOf(operation, operation === 'gmail.drafts.create' ? 'threadId' : 'id', threadIds)),
    `gmail.messages.list:labelIds!=${labelId}`,
    'gmail.messages.list:includeSpamTrash!=false',
    oneOf('gmail.messages.modify', 'addLabelIds', [labelId]),
    oneOf('gmail.messages.modify', 'removeLabelIds', [labelId, 'INBOX']),
    oneOf('gmail.threads.modify', 'addLabelIds', [labelId]),
    oneOf('gmail.threads.modify', 'removeLabelIds', [labelId, 'INBOX']),
    exact('gmail.drafts.create', 'to', email),
    'gmail.drafts.create:subject~=\\[ztab-live-test\\] .+',
  ],
});

export const driveBootstrap = (): CredentialSpec => ({
  name: 'ztab-live-drive-bootstrap', mode: 'approval', wholeDrive: true,
  operations: ['drive.files.create'],
  constraints: [
    exact('drive.files.create', 'name', 'ztab-live-test'),
    exact('drive.files.create', 'mimeType', 'application/vnd.google-apps.folder'),
  ],
});

export const driveWorkspaceTrash = (workspaceId: string): CredentialSpec => ({
  name: 'ztab-live-drive-workspace-trash', mode: 'approval', wholeDrive: true,
  operations: ['drive.files.trash'],
  constraints: [exact('drive.files.trash', 'fileId', workspaceId)],
});

export const driveWorker = (root: string, withDocReplace = false): CredentialSpec => {
  const operations = [
    'drive.files.list', 'drive.files.get', 'drive.files.readContent', 'drive.files.create',
    'drive.files.rename', 'drive.files.move', 'drive.files.trash', 'drive.files.untrash',
    'drive.files.updateContent',
    ...(withDocReplace ? ['drive.files.replaceDocContent'] : []),
  ];
  const constraints = [
    ...['drive.files.list', 'drive.files.create'].map((operation) => within(operation, 'parentId', root)),
    ...['drive.files.get', 'drive.files.readContent', 'drive.files.rename', 'drive.files.move',
      'drive.files.trash', 'drive.files.untrash', 'drive.files.updateContent',
      ...(withDocReplace ? ['drive.files.replaceDocContent'] : [])]
      .map((operation) => within(operation, 'fileId', root)),
    within('drive.files.move', 'newParentId', root),
    'drive.files.list:includeTrashed!=false',
    'drive.files.create:name~=(ztab-live-test|ztab-live-test-doc\\.md|A|B|S|C|f\\.txt|g\\.txt|h\\.txt)',
    'drive.files.create:mimeType~=text/plain|text/markdown|application/vnd\\.google-apps\\.folder',
    exact('drive.files.create', 'convertTo', 'document'),
    'drive.files.rename:name~=(f\\.txt|ztab-live-test-f-renamed\\.txt)',
    ...(withDocReplace ? [exact('drive.files.replaceDocContent', 'sourceMimeType', 'text/markdown')] : []),
    oneOf('drive.files.readContent', 'exportMimeType', ['text/markdown', 'text/plain']),
  ];
  return { name: 'ztab-live-drive-1', mode: 'approval', operations, constraints };
};

export const sharedAuto = (root: string): CredentialSpec => ({
  name: 'ztab-live-sharing-auto', mode: 'auto', operations: ['drive.files.create'],
  constraints: [
    within('drive.files.create', 'parentId', root),
    exact('drive.files.create', 'name', 'ztab-live-test-c4.txt'),
    exact('drive.files.create', 'mimeType', 'text/plain'),
  ],
});

export const credentialArgs = (spec: CredentialSpec, connectionId: string, expiresAt: string, googleCallsPerMinute = 60): string[] => [
  'cred', 'create', '--name', spec.name, '--connection', connectionId, '--mode', spec.mode,
  '--expires', expiresAt, '--google-calls-per-minute', String(googleCallsPerMinute),
  ...(spec.wholeDrive === true ? ['--whole-drive'] : []),
  ...spec.operations.flatMap((operation) => ['--allow', operation]),
  ...spec.constraints.flatMap((constraint) => ['--constrain', constraint]),
];
