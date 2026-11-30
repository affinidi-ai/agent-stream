import { execFile } from 'child_process';
import { randomBytes } from 'crypto';
import { promises as fs } from 'fs';
import * as path from 'path';

import { parseSettingsText } from './claude_code_settings';

/**
 * Reading and writing a folder's Claude Code settings, and keeping
 * `.claude/settings.local.json` out of git. The local settings file carries a
 * personal key, so it is written owner-only and never through a symbolic link.
 */

export const LOCAL_SETTINGS_PATH = '.claude/settings.local.json';
export const COMMITTED_SETTINGS_PATH = '.claude/settings.json';

const GIT_TIMEOUT_MS = 15000;

export type GitProtection = 'not-a-repository' | 'already-ignored' | 'excluded';

function settingsFile(folder: string, relative: string): string {
  return path.join(folder, ...relative.split('/'));
}

async function lstatIfPresent(file: string) {
  try {
    return await fs.lstat(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return undefined;
    }
    throw error;
  }
}

/** Parse a settings file, or return `undefined` when it does not exist. */
export async function readSettings(folder: string, relative: string): Promise<Record<string, unknown> | undefined> {
  let text: string;
  try {
    text = await fs.readFile(settingsFile(folder, relative), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return undefined;
    }
    throw error;
  }
  return parseSettingsText(text, relative);
}

/** Write `.claude/settings.local.json` atomically with mode 0600. */
export async function writeLocalSettings(folder: string, settings: Record<string, unknown>): Promise<string> {
  const dir = path.join(folder, '.claude');
  const dirStat = await lstatIfPresent(dir);
  if (dirStat?.isSymbolicLink()) {
    throw new Error('.claude is a symbolic link; refusing to write a personal key through it.');
  }
  if (dirStat && !dirStat.isDirectory()) {
    throw new Error('.claude exists and is not a directory.');
  }
  await fs.mkdir(dir, { recursive: true });
  const target = settingsFile(folder, LOCAL_SETTINGS_PATH);
  if ((await lstatIfPresent(target))?.isSymbolicLink()) {
    throw new Error(`${LOCAL_SETTINGS_PATH} is a symbolic link; refusing to replace it.`);
  }
  const temp = path.join(dir, `.settings.local.json.${randomBytes(8).toString('hex')}.tmp`);
  const handle = await fs.open(temp, 'wx', 0o600);
  try {
    try {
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

interface GitResult {
  code: number;
  stdout: string;
}

function runGit(folder: string, args: string[]): Promise<GitResult | undefined> {
  return new Promise((resolve, reject) => {
    execFile(
      'git',
      ['-c', 'core.fsmonitor=false', ...args],
      { cwd: folder, timeout: GIT_TIMEOUT_MS, windowsHide: true },
      (error, stdout) => {
        if (!error) {
          resolve({ code: 0, stdout: stdout.trim() });
          return;
        }
        const failure = error as NodeJS.ErrnoException & { code?: string | number; killed?: boolean };
        if (failure.code === 'ENOENT') {
          resolve(undefined);
        } else if (typeof failure.code === 'number' && !failure.killed) {
          resolve({ code: failure.code, stdout: stdout.trim() });
        } else {
          reject(new Error(`git ${args[0]} failed (${failure.message})`));
        }
      },
    );
  });
}

/** Escape a repository-relative path for use as a literal gitignore pattern. */
export function gitignoreLiteral(relative: string): string {
  const escaped = relative.replace(/[\\*?[\]]/g, '\\$&');
  return /^[#!]/.test(escaped) ? `\\${escaped}` : escaped;
}

async function isIgnored(folder: string): Promise<boolean> {
  const result = await runGit(folder, ['check-ignore', '-q', '--', LOCAL_SETTINGS_PATH]);
  if (result === undefined || (result.code !== 0 && result.code !== 1)) {
    throw new Error(`Could not ask git whether ${LOCAL_SETTINGS_PATH} is ignored.`);
  }
  return result.code === 0;
}

/**
 * Keep the local settings file out of git: refuse when it is already tracked,
 * and add it to the repository's `info/exclude` when nothing ignores it yet.
 * Folders outside a git repository (or without git installed) need nothing.
 */
export async function protectFromGit(folder: string): Promise<GitProtection> {
  const inside = await runGit(folder, ['rev-parse', '--is-inside-work-tree']);
  if (inside === undefined || inside.code !== 0 || inside.stdout !== 'true') {
    return 'not-a-repository';
  }
  const tracked = await runGit(folder, ['ls-files', '--error-unmatch', '--', LOCAL_SETTINGS_PATH]);
  if (tracked?.code === 0) {
    throw new Error(
      `${LOCAL_SETTINGS_PATH} is tracked by git, so a personal key written there could be committed. ` +
        `Stop tracking it first: git rm --cached ${LOCAL_SETTINGS_PATH}`,
    );
  }
  if (await isIgnored(folder)) {
    return 'already-ignored';
  }
  const excludePath = await runGit(folder, ['rev-parse', '--git-path', 'info/exclude']);
  const prefix = await runGit(folder, ['rev-parse', '--show-prefix']);
  if (!excludePath || excludePath.code !== 0 || !excludePath.stdout || !prefix || prefix.code !== 0) {
    throw new Error('Could not locate the git exclude file for this folder.');
  }
  const excludeFile = path.resolve(folder, excludePath.stdout);
  const pattern = gitignoreLiteral(`${prefix.stdout}${LOCAL_SETTINGS_PATH}`);
  let existing = '';
  try {
    existing = await fs.readFile(excludeFile, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw error;
    }
  }
  if (!existing.split(/\r?\n/).some((line) => line.trim() === pattern)) {
    await fs.mkdir(path.dirname(excludeFile), { recursive: true });
    const separator = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
    await fs.appendFile(excludeFile, `${separator}${pattern}\n`, 'utf8');
  }
  if (!(await isIgnored(folder))) {
    throw new Error(
      `${LOCAL_SETTINGS_PATH} is still not ignored by git (a .gitignore rule re-includes it); ` +
        'refusing to write a personal key there.',
    );
  }
  return 'excluded';
}
