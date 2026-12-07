import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { promises as fs } from 'fs';
import * as os from 'os';
import * as path from 'path';

import {
  COMMITTED_SETTINGS_PATH,
  CommandRunner,
  LOCAL_SETTINGS_PATH,
  assertWritableSettingsPath,
  findGit,
  gitignoreLiteral,
  protectFromGit,
  readSettings,
  restrictToCurrentUser,
  sidFromWhoami,
  writeLocalSettings,
} from './claude_code_files';

const posix = process.platform !== 'win32';
process.env.GIT_CONFIG_GLOBAL = os.devNull;
process.env.GIT_CONFIG_NOSYSTEM = '1';
process.env.XDG_CONFIG_HOME = path.join(os.tmpdir(), 'agent-stream-claude-no-git-config');
const created: string[] = [];
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
const RESTRICT_FAILED = /^Error: Could not restrict the personal key file to your Windows account; refusing to write it\.$/;

after(async () => {
  await Promise.all(created.map((dir) => fs.rm(dir, { recursive: true, force: true })));
});

async function tempDir(): Promise<string> {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'agent-stream-claude-')));
  created.push(dir);
  return dir;
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

async function gitRepo(): Promise<string> {
  const dir = await tempDir();
  git(dir, 'init', '-q');
  return dir;
}

async function excludeLines(dir: string): Promise<string[]> {
  return (await fs.readFile(path.join(dir, '.git', 'info', 'exclude'), 'utf8')).split('\n');
}

async function fakeGit(dir: string, mode = 0o755): Promise<string> {
  await fs.mkdir(dir, { recursive: true });
  const file = path.join(dir, 'git');
  await fs.writeFile(file, '#!/bin/sh\nexit 0\n', { mode });
  await fs.chmod(file, mode);
  return file;
}

test('writeLocalSettings creates .claude and writes an owner-only file', async () => {
  const dir = await tempDir();
  const file = await writeLocalSettings(dir, { env: { A: '1' } });
  assert.equal(file, path.join(dir, '.claude', 'settings.local.json'));
  assert.deepEqual(await readSettings(dir, LOCAL_SETTINGS_PATH), { env: { A: '1' } });
  if (posix) {
    assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
  }
  assert.deepEqual(
    (await fs.readdir(path.join(dir, '.claude'))).filter((name) => name.endsWith('.tmp')),
    [],
  );
});

test('writeLocalSettings replaces an existing file and tightens its mode', async () => {
  const dir = await tempDir();
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), '{"old":true}', { mode: 0o644 });
  const file = await writeLocalSettings(dir, { fresh: true });
  assert.deepEqual(JSON.parse(await fs.readFile(file, 'utf8')), { fresh: true });
  if (posix) {
    assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
  }
});

test('writeLocalSettings refuses symbolic links', { skip: !posix }, async () => {
  const dir = await tempDir();
  const elsewhere = await tempDir();
  await fs.symlink(elsewhere, path.join(dir, '.claude'));
  await assert.rejects(writeLocalSettings(dir, {}), /symbolic link/);

  const other = await tempDir();
  await fs.mkdir(path.join(other, '.claude'));
  await fs.symlink(path.join(elsewhere, 'target.json'), path.join(other, '.claude', 'settings.local.json'));
  await assert.rejects(writeLocalSettings(other, {}), /symbolic link/);
  await assert.rejects(fs.stat(path.join(elsewhere, 'target.json')), /ENOENT/);
});

test('writeLocalSettings restricts the empty temporary file before writing the key into it', async () => {
  const dir = await tempDir();
  const seen: Array<{ file: string; size: number }> = [];
  const file = await writeLocalSettings(dir, { env: { A: '1' } }, async (temp) => {
    seen.push({ file: temp, size: (await fs.stat(temp)).size });
  });
  assert.equal(seen.length, 1);
  assert.equal(path.dirname(seen[0].file), path.join(dir, '.claude'));
  assert.match(path.basename(seen[0].file), /^\.settings\.local\.json\.[0-9a-f]{16}\.tmp$/);
  assert.equal(seen[0].size, 0);
  assert.deepEqual(JSON.parse(await fs.readFile(file, 'utf8')), { env: { A: '1' } });
});

test('writeLocalSettings deletes the temporary file and keeps the old file when the restriction fails', async () => {
  const dir = await tempDir();
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), '{"old":true}');
  const failing: CommandRunner = async () => {
    throw new Error('Access is denied.');
  };
  await assert.rejects(
    writeLocalSettings(dir, { env: { KEY: 'assec_secret' } }, (temp) => restrictToCurrentUser(temp, failing, 'C:\\Windows')),
    (error: unknown) => RESTRICT_FAILED.test(String(error)),
  );
  assert.deepEqual(await fs.readdir(path.join(dir, '.claude')), ['settings.local.json']);
  assert.equal(await fs.readFile(path.join(dir, '.claude', 'settings.local.json'), 'utf8'), '{"old":true}');
});

test('restrictToCurrentUser runs whoami and icacls from System32 with the account SID', async () => {
  const calls: Array<[string, string[]]> = [];
  const run: CommandRunner = async (file, args) => {
    calls.push([file, args]);
    return file.endsWith('whoami.exe') ? `"contoso\\dana","${SID}"\r\n` : 'processed file';
  };
  await restrictToCurrentUser('C:\\repo\\.claude\\.settings.local.json.0a1b.tmp', run, 'D:\\Windows');
  assert.deepEqual(calls, [
    ['D:\\Windows\\System32\\whoami.exe', ['/user', '/fo', 'csv', '/nh']],
    [
      'D:\\Windows\\System32\\icacls.exe',
      ['C:\\repo\\.claude\\.settings.local.json.0a1b.tmp', '/inheritance:r', '/grant:r', `*${SID}:F`],
    ],
  ]);
});

test('restrictToCurrentUser falls back to C:\\Windows without an absolute SystemRoot', async () => {
  for (const systemRoot of [undefined, '', 'Windows']) {
    const files: string[] = [];
    const run: CommandRunner = async (file) => {
      files.push(file);
      return `"contoso\\dana","${SID}"`;
    };
    await restrictToCurrentUser('C:\\repo\\x.tmp', run, systemRoot);
    assert.deepEqual(files, ['C:\\Windows\\System32\\whoami.exe', 'C:\\Windows\\System32\\icacls.exe']);
  }
});

test('restrictToCurrentUser fails closed on an unreadable SID or a failed icacls', async () => {
  const calls: string[] = [];
  const badSid: CommandRunner = async (file) => {
    calls.push(file);
    return '"contoso\\dana","S-1-5-21-1-2-3 /grant Everyone:F"';
  };
  await assert.rejects(restrictToCurrentUser('C:\\x.tmp', badSid, 'C:\\Windows'), (error: unknown) =>
    RESTRICT_FAILED.test(String(error)),
  );
  assert.deepEqual(calls, ['C:\\Windows\\System32\\whoami.exe']);

  const icaclsFails: CommandRunner = async (file) => {
    if (file.endsWith('icacls.exe')) {
      throw new Error('Command failed');
    }
    return `"contoso\\dana","${SID}"`;
  };
  await assert.rejects(restrictToCurrentUser('C:\\x.tmp', icaclsFails, 'C:\\Windows'), (error: unknown) =>
    RESTRICT_FAILED.test(String(error)),
  );
});

test('sidFromWhoami reads the second CSV field only when it is a SID', () => {
  assert.equal(sidFromWhoami(`"contoso\\dana","${SID}"\r\n`), SID);
  assert.equal(sidFromWhoami('"nt authority\\system","S-1-5-18"'), 'S-1-5-18');
  assert.equal(sidFromWhoami('"contoso\\dana","S-1-5"'), undefined);
  assert.equal(sidFromWhoami('"contoso\\dana","s-1-5-18"'), undefined);
  assert.equal(sidFromWhoami('USER INFORMATION'), undefined);
  assert.equal(sidFromWhoami(''), undefined);
});

test('readSettings returns undefined for a missing file and refuses invalid JSON', async () => {
  const dir = await tempDir();
  assert.equal(await readSettings(dir, LOCAL_SETTINGS_PATH), undefined);
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), '{not json');
  await assert.rejects(readSettings(dir, LOCAL_SETTINGS_PATH), /not valid JSON/);
});

test('readSettings treats invalid UTF-8 as invalid JSON and refuses files over 1 MiB', async () => {
  const dir = await tempDir();
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.json'), Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x7d]));
  await assert.rejects(readSettings(dir, COMMITTED_SETTINGS_PATH), /settings\.json is not valid JSON/);
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), `{"pad":"${'a'.repeat(1024 * 1024)}"}`);
  await assert.rejects(readSettings(dir, LOCAL_SETTINGS_PATH), /larger than 1 MiB/);
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), `\ufeff{"env":{"A":"1"}}`);
  assert.deepEqual(await readSettings(dir, LOCAL_SETTINGS_PATH), { env: { A: '1' } });
});

test('readSettings follows a symbolic link only to a regular file', { skip: !posix }, async () => {
  const dir = await tempDir();
  const elsewhere = await tempDir();
  await fs.mkdir(path.join(dir, '.claude'));
  const committed = path.join(dir, '.claude', 'settings.json');
  await fs.writeFile(path.join(elsewhere, 'shared.json'), '{"env":{"X":"1"}}');
  await fs.symlink(path.join(elsewhere, 'shared.json'), committed);
  assert.deepEqual(await readSettings(dir, COMMITTED_SETTINGS_PATH), { env: { X: '1' } });

  await fs.rm(committed);
  await fs.symlink(elsewhere, committed);
  await assert.rejects(readSettings(dir, COMMITTED_SETTINGS_PATH), /not a regular file/);

  await fs.rm(committed);
  await fs.symlink(path.join(elsewhere, 'missing.json'), committed);
  await assert.rejects(readSettings(dir, COMMITTED_SETTINGS_PATH), /not a regular file/);

  await fs.rm(committed);
  execFileSync('mkfifo', [committed]);
  await assert.rejects(readSettings(dir, COMMITTED_SETTINGS_PATH), /not a regular file/);

  await fs.rm(committed);
  await fs.mkdir(committed);
  await assert.rejects(readSettings(dir, COMMITTED_SETTINGS_PATH), /not a regular file/);
});

test('assertWritableSettingsPath refuses a linked or misplaced .claude and a linked settings file', async () => {
  const dir = await tempDir();
  await assertWritableSettingsPath(dir);
  await fs.writeFile(path.join(dir, '.claude'), 'not a folder');
  await assert.rejects(assertWritableSettingsPath(dir), /not a directory/);
  if (posix) {
    const elsewhere = await tempDir();
    const linked = await tempDir();
    await fs.symlink(elsewhere, path.join(linked, '.claude'));
    await assert.rejects(assertWritableSettingsPath(linked), /\.claude is a symbolic link/);
    const target = await tempDir();
    await fs.mkdir(path.join(target, '.claude'));
    await fs.writeFile(path.join(elsewhere, 'real.json'), '{}');
    await fs.symlink(path.join(elsewhere, 'real.json'), path.join(target, '.claude', 'settings.local.json'));
    await assert.rejects(assertWritableSettingsPath(target), /settings\.local\.json is a symbolic link/);
  }
});

test('gitignoreLiteral escapes glob characters and a leading comment or negation', () => {
  assert.equal(gitignoreLiteral('.claude/settings.local.json'), '.claude/settings.local.json');
  assert.equal(gitignoreLiteral('a[1]*?/x'), 'a\\[1\\]\\*\\?/x');
  assert.equal(gitignoreLiteral('#team/x'), '\\#team/x');
  assert.equal(gitignoreLiteral('!team/x'), '\\!team/x');
});

test('findGit takes git from an absolute PATH entry outside the folder', { skip: !posix }, async () => {
  const folder = await tempDir();
  const outside = await tempDir();
  await fakeGit(path.join(folder, 'bin'));
  await fakeGit(path.join(outside, 'not-executable'), 0o644);
  await fs.mkdir(path.join(outside, 'directory', 'git'), { recursive: true });
  await fs.symlink(path.join(folder, 'bin'), path.join(outside, 'linked-into-folder'));
  const expected = await fakeGit(path.join(outside, 'bin'));
  const searchPath = [
    '',
    '.',
    'bin',
    path.join(folder, 'bin'),
    path.join(outside, 'linked-into-folder'),
    path.join(outside, 'missing'),
    path.join(outside, 'not-executable'),
    path.join(outside, 'directory'),
    path.join(outside, 'bin'),
  ].join(path.delimiter);
  assert.equal(await findGit(folder, searchPath), expected);
});

test('findGit finds nothing when every candidate is relative or inside the folder', { skip: !posix }, async () => {
  const folder = await tempDir();
  await fakeGit(path.join(folder, 'bin'));
  await fakeGit(folder);
  const searchPath = ['', '.', 'bin', folder, path.join(folder, 'bin')].join(path.delimiter);
  assert.equal(await findGit(path.join(folder, '.'), searchPath), undefined);
  assert.equal(await findGit(folder, ''), undefined);
});

test('protectFromGit does nothing outside a git repository', async () => {
  const dir = await tempDir();
  assert.equal(await protectFromGit(dir), 'not-a-repository');
});

test('protectFromGit adds the file to info/exclude once', async () => {
  const dir = await gitRepo();
  assert.equal(await protectFromGit(dir), 'excluded');
  assert.equal(await protectFromGit(dir), 'already-excluded');
  const lines = await excludeLines(dir);
  assert.equal(lines.filter((line) => line === '.claude/settings.local.json').length, 1);
});

test('protectFromGit anchors the pattern to a subfolder of the repository', async () => {
  const dir = await gitRepo();
  const sub = path.join(dir, 'services', 'api');
  await fs.mkdir(sub, { recursive: true });
  assert.equal(await protectFromGit(sub), 'excluded');
  assert.ok((await excludeLines(dir)).includes('services/api/.claude/settings.local.json'));
  assert.equal(git(sub, 'check-ignore', '.claude/settings.local.json'), '.claude/settings.local.json');
});

test('protectFromGit adds the exclude pattern even when a .gitignore rule already ignores the file', async () => {
  const dir = await gitRepo();
  await fs.writeFile(path.join(dir, '.gitignore'), '.claude/settings.local.json\n');
  assert.equal(await protectFromGit(dir), 'excluded');
  assert.ok((await excludeLines(dir)).includes('.claude/settings.local.json'));
});

test('protectFromGit writes the exclude file of a linked worktree into the shared git directory', async () => {
  const main = await gitRepo();
  git(main, '-c', 'user.email=dana@example.com', '-c', 'user.name=Dana', 'commit', '-q', '--allow-empty', '-m', 'init');
  const worktree = path.join(await tempDir(), 'wt');
  git(main, 'worktree', 'add', '-q', worktree);
  assert.equal(await protectFromGit(worktree), 'excluded');
  assert.ok((await excludeLines(main)).includes('.claude/settings.local.json'));
  assert.equal(git(worktree, 'check-ignore', '.claude/settings.local.json'), '.claude/settings.local.json');
});

test('protectFromGit refuses a tracked settings file', async () => {
  const dir = await gitRepo();
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), '{}');
  git(dir, 'add', '-f', '.claude/settings.local.json');
  await assert.rejects(protectFromGit(dir), /tracked by git/);
});

test('protectFromGit refuses when a .gitignore rule re-includes the file', async () => {
  const dir = await gitRepo();
  await fs.writeFile(path.join(dir, '.gitignore'), '!.claude/settings.local.json\n');
  await assert.rejects(protectFromGit(dir), /still not ignored/);
});

test('protectFromGit refuses a repository git cannot read', async () => {
  const dir = await gitRepo();
  git(dir, 'config', 'core.repositoryformatversion', '99');
  await assert.rejects(
    protectFromGit(dir),
    (error: unknown) =>
      error instanceof Error &&
      error.message ===
        `git could not read the repository at ${dir} (fatal: Expected git repo version <= 1, found 99); ` +
          'refusing to write a personal key there.',
  );
});

test('protectFromGit refuses an exclude file or info folder that is a symbolic link', { skip: !posix }, async () => {
  const elsewhere = await tempDir();
  const dir = await gitRepo();
  await fs.rm(path.join(dir, '.git', 'info', 'exclude'), { force: true });
  await fs.symlink(path.join(elsewhere, 'exclude'), path.join(dir, '.git', 'info', 'exclude'));
  await assert.rejects(protectFromGit(dir), /exclude is a symbolic link/);

  const other = await gitRepo();
  await fs.rm(path.join(other, '.git', 'info'), { recursive: true, force: true });
  await fs.symlink(elsewhere, path.join(other, '.git', 'info'));
  await assert.rejects(protectFromGit(other), /info is a symbolic link/);
  assert.deepEqual(await fs.readdir(elsewhere), []);
});

test('protectFromGit refuses a repository when git is not on PATH', async () => {
  const dir = await gitRepo();
  const sub = path.join(dir, 'services');
  await fs.mkdir(sub);
  const message =
    'git was not found on PATH, so .claude/settings.local.json cannot be kept out of the repository. ' +
    'Install git or add it to PATH, then connect again.';
  await assert.rejects(protectFromGit(sub, ''), (error: unknown) => error instanceof Error && error.message === message);
  assert.equal(await protectFromGit(await tempDir(), ''), 'not-a-repository');
});
