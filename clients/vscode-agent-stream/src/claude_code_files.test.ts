import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { promises as fs } from 'fs';
import * as os from 'os';
import * as path from 'path';

import {
  LOCAL_SETTINGS_PATH,
  gitignoreLiteral,
  protectFromGit,
  readSettings,
  writeLocalSettings,
} from './claude_code_files';

const posix = process.platform !== 'win32';
process.env.GIT_CONFIG_GLOBAL = os.devNull;
process.env.GIT_CONFIG_NOSYSTEM = '1';
const created: string[] = [];

after(async () => {
  await Promise.all(created.map((dir) => fs.rm(dir, { recursive: true, force: true })));
});

async function tempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'agent-stream-claude-'));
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

test('readSettings returns undefined for a missing file and refuses invalid JSON', async () => {
  const dir = await tempDir();
  assert.equal(await readSettings(dir, LOCAL_SETTINGS_PATH), undefined);
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), '{not json');
  await assert.rejects(readSettings(dir, LOCAL_SETTINGS_PATH), /not valid JSON/);
});

test('gitignoreLiteral escapes glob characters and a leading comment or negation', () => {
  assert.equal(gitignoreLiteral('.claude/settings.local.json'), '.claude/settings.local.json');
  assert.equal(gitignoreLiteral('a[1]*?/x'), 'a\\[1\\]\\*\\?/x');
  assert.equal(gitignoreLiteral('#team/x'), '\\#team/x');
  assert.equal(gitignoreLiteral('!team/x'), '\\!team/x');
});

test('protectFromGit does nothing outside a git repository', async () => {
  const dir = await tempDir();
  assert.equal(await protectFromGit(dir), 'not-a-repository');
});

test('protectFromGit adds the file to info/exclude once', async () => {
  const dir = await gitRepo();
  assert.equal(await protectFromGit(dir), 'excluded');
  assert.equal(await protectFromGit(dir), 'already-ignored');
  const exclude = await fs.readFile(path.join(dir, '.git', 'info', 'exclude'), 'utf8');
  assert.equal(exclude.split('\n').filter((line) => line === '.claude/settings.local.json').length, 1);
});

test('protectFromGit anchors the pattern to a subfolder of the repository', async () => {
  const dir = await gitRepo();
  const sub = path.join(dir, 'services', 'api');
  await fs.mkdir(sub, { recursive: true });
  assert.equal(await protectFromGit(sub), 'excluded');
  const exclude = await fs.readFile(path.join(dir, '.git', 'info', 'exclude'), 'utf8');
  assert.match(exclude, /^services\/api\/\.claude\/settings\.local\.json$/m);
  assert.equal(git(sub, 'check-ignore', '.claude/settings.local.json'), '.claude/settings.local.json');
});

test('protectFromGit leaves an already ignored file alone', async () => {
  const dir = await gitRepo();
  await fs.writeFile(path.join(dir, '.gitignore'), '.claude/settings.local.json\n');
  assert.equal(await protectFromGit(dir), 'already-ignored');
});

test('protectFromGit refuses a tracked settings file', async () => {
  const dir = await gitRepo();
  await fs.mkdir(path.join(dir, '.claude'));
  await fs.writeFile(path.join(dir, '.claude', 'settings.local.json'), '{}');
  git(dir, 'add', '.claude/settings.local.json');
  await assert.rejects(protectFromGit(dir), /tracked by git/);
});

test('protectFromGit refuses when a .gitignore rule re-includes the file', async () => {
  const dir = await gitRepo();
  await fs.writeFile(path.join(dir, '.gitignore'), '!.claude/settings.local.json\n');
  await assert.rejects(protectFromGit(dir), /still not ignored/);
});
