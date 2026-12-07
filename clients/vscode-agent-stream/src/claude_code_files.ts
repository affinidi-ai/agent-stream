import { ExecFileException, execFile } from 'child_process';
import { randomBytes } from 'crypto';
import { constants as fsConstants, promises as fs } from 'fs';
import * as os from 'os';
import * as path from 'path';

import { displayable, parseSettingsText } from './claude_code_settings';

/**
 * Reading and writing a folder's Claude Code settings, and keeping
 * `.claude/settings.local.json` out of git. The local settings file carries a
 * personal key, so it is written owner-only and never through a symbolic link.
 */

export const LOCAL_SETTINGS_PATH = '.claude/settings.local.json';
export const COMMITTED_SETTINGS_PATH = '.claude/settings.json';

const GIT_TIMEOUT_MS = 15000;
const WINDOWS_TOOL_TIMEOUT_MS = 15000;
const MAX_SETTINGS_BYTES = 1024 * 1024;
const WINDOWS_SID = /^S-1-[0-9]+(-[0-9]+)+$/;

export type GitProtection = 'not-a-repository' | 'already-excluded' | 'excluded';

/** Runs a program with an argument array and no shell, resolving with its standard output. */
export type CommandRunner = (file: string, args: string[]) => Promise<string>;

function settingsFile(folder: string, relative: string): string {
  return path.join(folder, ...relative.split('/'));
}

async function ifPresent<T>(read: () => Promise<T>): Promise<T | undefined> {
  try {
    return await read();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return undefined;
    }
    throw error;
  }
}

function lstatIfPresent(file: string) {
  return ifPresent(() => fs.lstat(file));
}

function isInside(child: string, parent: string): boolean {
  const relative = path.relative(parent, child);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

/**
 * Parse a settings file, or return `undefined` when it does not exist. A
 * symbolic link is followed only to a regular file, and files over 1 MiB or
 * not in UTF-8 are refused.
 */
export async function readSettings(folder: string, relative: string): Promise<Record<string, unknown> | undefined> {
  const file = settingsFile(folder, relative);
  const entry = await lstatIfPresent(file);
  if (!entry) {
    return undefined;
  }
  const target = entry.isSymbolicLink() ? await ifPresent(() => fs.stat(file)) : entry;
  if (!target?.isFile()) {
    throw new Error(`${relative} is not a regular file.`);
  }
  if (target.size > MAX_SETTINGS_BYTES) {
    throw new Error(`${relative} is larger than 1 MiB.`);
  }
  const bytes = await fs.readFile(file);
  if (bytes.length > MAX_SETTINGS_BYTES) {
    throw new Error(`${relative} is larger than 1 MiB.`);
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error(`${relative} is not valid JSON (it is not UTF-8 text).`);
  }
  return parseSettingsText(text, relative);
}

/** Refuse a `.claude` folder or local settings file that is a symbolic link. */
export async function assertWritableSettingsPath(folder: string): Promise<void> {
  const dirStat = await lstatIfPresent(path.join(folder, '.claude'));
  if (dirStat?.isSymbolicLink()) {
    throw new Error('.claude is a symbolic link; refusing to write a personal key through it.');
  }
  if (dirStat && !dirStat.isDirectory()) {
    throw new Error('.claude exists and is not a directory.');
  }
  if ((await lstatIfPresent(settingsFile(folder, LOCAL_SETTINGS_PATH)))?.isSymbolicLink()) {
    throw new Error(`${LOCAL_SETTINGS_PATH} is a symbolic link; refusing to replace it.`);
  }
}

function runCommand(file: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { timeout: WINDOWS_TOOL_TIMEOUT_MS, windowsHide: true, shell: false }, (error, stdout) => {
      if (error) {
        reject(error);
      } else {
        resolve(stdout);
      }
    });
  });
}

/** The account SID in the output of `whoami /user /fo csv /nh`. */
export function sidFromWhoami(output: string): string | undefined {
  const sid = /^"(?:[^"]|"")*","((?:[^"]|"")*)"/.exec(output.trim())?.[1];
  return sid !== undefined && WINDOWS_SID.test(sid) ? sid : undefined;
}

/** Leave only the current Windows account with access to `file`, removing inherited entries. */
export async function restrictToCurrentUser(
  file: string,
  run: CommandRunner = runCommand,
  systemRoot: string | undefined = process.env.SystemRoot,
): Promise<void> {
  const root = systemRoot && path.win32.isAbsolute(systemRoot) ? systemRoot : 'C:\\Windows';
  const system32 = path.win32.join(root, 'System32');
  try {
    const sid = sidFromWhoami(await run(path.win32.join(system32, 'whoami.exe'), ['/user', '/fo', 'csv', '/nh']));
    if (sid === undefined) {
      throw new Error('whoami returned no account SID.');
    }
    await run(path.win32.join(system32, 'icacls.exe'), [file, '/inheritance:r', '/grant:r', `*${sid}:F`]);
  } catch (cause) {
    throw new Error('Could not restrict the personal key file to your Windows account; refusing to write it.', {
      cause,
    });
  }
}

function restrictOnWindows(file: string): Promise<void> {
  return process.platform === 'win32' ? restrictToCurrentUser(file) : Promise.resolve();
}

/**
 * Write `.claude/settings.local.json` atomically with mode 0600. `restrict`
 * runs on the empty temporary file before anything is written into it.
 */
export async function writeLocalSettings(
  folder: string,
  settings: Record<string, unknown>,
  restrict: (file: string) => Promise<void> = restrictOnWindows,
): Promise<string> {
  await assertWritableSettingsPath(folder);
  const dir = path.join(folder, '.claude');
  await fs.mkdir(dir, { recursive: true });
  const target = settingsFile(folder, LOCAL_SETTINGS_PATH);
  const temp = path.join(dir, `.settings.local.json.${randomBytes(8).toString('hex')}.tmp`);
  const handle = await fs.open(temp, 'wx', 0o600);
  try {
    try {
      await restrict(temp);
      await handle.writeFile(`${JSON.stringify(settings, null, 2)}\n`, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fs.chmod(temp, 0o600);
    await fs.rename(temp, target);
  } catch (error) {
    await fs.rm(temp, { force: true });
    throw error;
  }
  return target;
}

async function isExecutableFile(file: string): Promise<boolean> {
  try {
    if (!(await fs.stat(file)).isFile()) {
      return false;
    }
    if (process.platform !== 'win32') {
      await fs.access(file, fsConstants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

async function realpathOrUndefined(file: string): Promise<string | undefined> {
  try {
    return await fs.realpath(file);
  } catch {
    return undefined;
  }
}

/**
 * The absolute path of git from the absolute `searchPath` entries, skipping
 * empty, relative and `.` entries and any entry inside `folder`, so a
 * repository cannot supply its own git.
 */
export async function findGit(folder: string, searchPath: string = process.env.PATH ?? ''): Promise<string | undefined> {
  const name = process.platform === 'win32' ? 'git.exe' : 'git';
  const root = path.resolve(folder);
  const realRoot = (await realpathOrUndefined(root)) ?? root;
  for (const entry of searchPath.split(path.delimiter)) {
    if (!path.isAbsolute(entry)) {
      continue;
    }
    const dir = await realpathOrUndefined(entry);
    if (dir === undefined || isInside(path.resolve(entry), root) || isInside(dir, realRoot)) {
      continue;
    }
    const candidate = path.join(entry, name);
    if (await isExecutableFile(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

async function hasGitEntry(folder: string): Promise<boolean> {
  let dir = path.resolve(folder);
  for (;;) {
    if (await lstatIfPresent(path.join(dir, '.git'))) {
      return true;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      return false;
    }
    dir = parent;
  }
}

interface GitResult {
  code: number;
  stdout: string;
  stderr: string;
}

function neutralDirectory(): string {
  return os.homedir() || os.tmpdir();
}

function runGit(git: string, folder: string, args: string[]): Promise<GitResult> {
  return new Promise((resolve, reject) => {
    execFile(
      git,
      ['-c', 'core.fsmonitor=false', '-C', folder, ...args],
      {
        cwd: neutralDirectory(),
        env: { ...process.env, LC_ALL: 'C' },
        timeout: GIT_TIMEOUT_MS,
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        const output = stdout.replace(/\r?\n$/, '');
        if (!error) {
          resolve({ code: 0, stdout: output, stderr });
          return;
        }
        const failure = error as ExecFileException;
        if (typeof failure.code === 'number' && !failure.killed) {
          resolve({ code: failure.code, stdout: output, stderr });
        } else {
          reject(new Error(failure.killed ? `git ${args[0]} timed out` : `git ${args[0]} failed (${failure.message})`));
        }
      },
    );
  });
}

function firstLine(text: string): string {
  return text.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim() ?? '';
}

function unreadableRepository(folder: string, detail: string): Error {
  return new Error(
    `git could not read the repository at ${folder} (${displayable(detail)}); refusing to write a personal key there.`,
  );
}

/** Escape a repository-relative path for use as a literal gitignore pattern. */
export function gitignoreLiteral(relative: string): string {
  const escaped = relative.replace(/[\\*?[\]]/g, '\\$&');
  return /^[#!]/.test(escaped) ? `\\${escaped}` : escaped;
}

async function isRepository(git: string, folder: string): Promise<boolean> {
  let inside: GitResult;
  try {
    inside = await runGit(git, folder, ['rev-parse', '--is-inside-work-tree']);
  } catch (error) {
    throw unreadableRepository(folder, error instanceof Error ? error.message : String(error));
  }
  if (inside.code === 0) {
    return inside.stdout === 'true';
  }
  if (inside.stderr.includes('not a git repository')) {
    return false;
  }
  throw unreadableRepository(folder, firstLine(inside.stderr) || `git exited with ${inside.code}`);
}

async function isIgnored(git: string, folder: string): Promise<boolean> {
  const result = await runGit(git, folder, ['check-ignore', '-q', '--', LOCAL_SETTINGS_PATH]);
  if (result.code !== 0 && result.code !== 1) {
    throw new Error(`Could not ask git whether ${LOCAL_SETTINGS_PATH} is ignored.`);
  }
  return result.code === 0;
}

/**
 * The repository's `info/exclude`, refused when it or `info/` is a symbolic
 * link or when it lies outside the repository's git directory.
 */
async function excludeFile(git: string, folder: string): Promise<string> {
  const excludePath = await runGit(git, folder, ['rev-parse', '--git-path', 'info/exclude']);
  const gitDir = await runGit(git, folder, ['rev-parse', '--git-common-dir']);
  if (excludePath.code !== 0 || !excludePath.stdout || gitDir.code !== 0 || !gitDir.stdout) {
    throw new Error('Could not locate the git exclude file for this folder.');
  }
  const file = path.resolve(folder, excludePath.stdout);
  if (!isInside(file, path.resolve(folder, gitDir.stdout))) {
    throw new Error("The git exclude file is outside the repository's git directory; refusing to use it.");
  }
  for (const entry of [path.dirname(file), file]) {
    if ((await lstatIfPresent(entry))?.isSymbolicLink()) {
      throw new Error(`${entry} is a symbolic link; refusing to write the git exclude file through it.`);
    }
  }
  return file;
}

/** Add the literal pattern to `info/exclude` unless it is there; true when it was added. */
async function ensureExcluded(git: string, folder: string): Promise<boolean> {
  const prefix = await runGit(git, folder, ['rev-parse', '--show-prefix']);
  if (prefix.code !== 0) {
    throw new Error('Could not locate this folder within its git repository.');
  }
  const file = await excludeFile(git, folder);
  const pattern = gitignoreLiteral(`${prefix.stdout}${LOCAL_SETTINGS_PATH}`);
  const existing = (await ifPresent(() => fs.readFile(file, 'utf8'))) ?? '';
  if (existing.split(/\r?\n/).some((line) => line.trim() === pattern)) {
    return false;
  }
  await fs.mkdir(path.dirname(file), { recursive: true });
  const separator = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
  await fs.appendFile(file, `${separator}${pattern}\n`, 'utf8');
  return true;
}

/**
 * Keep the local settings file out of git: refuse when it is already tracked,
 * and make sure the repository's `info/exclude` names it, whatever else
 * ignores it. Folders outside a git repository need nothing; a folder that
 * looks like part of one is refused when git cannot be found or cannot read it.
 */
export async function protectFromGit(folder: string, searchPath?: string): Promise<GitProtection> {
  const git = await findGit(folder, searchPath);
  if (git === undefined) {
    if (await hasGitEntry(folder)) {
      throw new Error(
        `git was not found on PATH, so ${LOCAL_SETTINGS_PATH} cannot be kept out of the repository. ` +
          'Install git or add it to PATH, then connect again.',
      );
    }
    return 'not-a-repository';
  }
  if (!(await isRepository(git, folder))) {
    return 'not-a-repository';
  }
  const tracked = await runGit(git, folder, ['ls-files', '--error-unmatch', '--', LOCAL_SETTINGS_PATH]);
  if (tracked.code === 0) {
    throw new Error(
      `${LOCAL_SETTINGS_PATH} is tracked by git, so a personal key written there could be committed. ` +
        `Stop tracking it first: git rm --cached ${LOCAL_SETTINGS_PATH}`,
    );
  }
  const added = await ensureExcluded(git, folder);
  if (!(await isIgnored(git, folder))) {
    throw new Error(
      `${LOCAL_SETTINGS_PATH} is still not ignored by git (a .gitignore rule re-includes it); ` +
        'refusing to write a personal key there.',
    );
  }
  return added ? 'excluded' : 'already-excluded';
}
