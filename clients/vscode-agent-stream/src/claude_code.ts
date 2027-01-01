import * as vscode from 'vscode';

import { acquireToken, resolveEntraConfig } from './auth';
import { IdeBootstrap, accessPoint, allowLocalEndpoints, fetchBootstrap } from './catalog';
import {
  COMMITTED_SETTINGS_PATH,
  LOCAL_SETTINGS_PATH,
  assertWritableSettingsPath,
  protectFromGit,
  readSettings,
  writeLocalSettings,
} from './claude_code_files';
import {
  MAX_NAME_LENGTH,
  PersonalKey,
  PersonalKeyProject,
  ProjectCandidate,
  baseUrlFromSettings,
  chooseProject,
  customHeaderValue,
  displayable,
  hasExpired,
  localEnv,
  mergeLocalSettings,
  needsRenewal,
  parseCachedKey,
  projectFromSettings,
  sameBaseUrl,
} from './claude_code_settings';
import { log, logError, showLog } from './log';
import { PersonalKeyError, assertHttpsOrLoopback, checkPersonalKey, issuePersonalKey } from './personal_key';
import { bootstrapAuth } from './provider';
import { EndpointSecurityOptions, validateEndpointBase } from './security';

/**
 * Connects Claude Code in a workspace folder to the IDE Surface configured in
 * `agentStream.endpoint`: signs the developer in, obtains a personal key, and
 * writes the endpoint, key and project into the folder's
 * `.claude/settings.local.json`. The key is cached in SecretStorage per
 * endpoint and renewed in the background while VS Code is open.
 */

export const CONNECT_COMMAND = 'agent-stream.connectClaudeCode';
const KEY_SECRET_PREFIX = 'agentStream.claudeCode.personalKey:';
const CONNECTED_FOLDERS_KEY = 'agentStream.claudeCode.connectedFolders';
const REFRESH_INTERVAL_MS = 6 * 60 * 60 * 1000;

interface ConnectedFolder {
  fsPath: string;
  endpoint: string;
}

interface Gateway {
  endpoint: string;
  url: URL;
  securityOptions: EndpointSecurityOptions;
  bootstrap: IdeBootstrap;
  personalKeyPath: string;
}

interface IssuedKey {
  key: PersonalKey;
  account: string;
}

class MissingEndpointError extends Error {
  constructor() {
    super('Set "agentStream.endpoint" to your IDE Surface Access Point URL first.');
    this.name = 'MissingEndpointError';
  }
}

let keyQueue: Promise<unknown> = Promise.resolve();
let reconnectPrompted = false;

function serialized<T>(task: () => Promise<T>): Promise<T> {
  const run = keyQueue.then(task, task);
  keyQueue = run.catch(() => undefined);
  return run;
}

function secretName(endpoint: string): string {
  return `${KEY_SECRET_PREFIX}${endpoint}`;
}

async function trustedGateway(endpoint: string = accessPoint()): Promise<Gateway> {
  if (!endpoint) {
    throw new MissingEndpointError();
  }
  const securityOptions = { allowLocalDevelopment: allowLocalEndpoints() };
  const url = await validateEndpointBase(endpoint, securityOptions);
  assertHttpsOrLoopback(url);
  const bootstrap = await fetchBootstrap(endpoint);
  if (!bootstrap) {
    throw new Error(`The IDE Surface at ${endpoint} publishes no sign-in, so it cannot issue a personal key.`);
  }
  const personalKeyPath = typeof bootstrap.personal_key_path === 'string' ? bootstrap.personal_key_path.trim() : '';
  if (!personalKeyPath) {
    throw new Error(`The IDE Surface at ${endpoint} does not issue personal keys.`);
  }
  return { endpoint, url, securityOptions, bootstrap, personalKeyPath };
}

async function cachedKey(context: vscode.ExtensionContext, endpoint: string): Promise<PersonalKey | undefined> {
  const raw = await context.secrets.get(secretName(endpoint));
  if (!raw) {
    return undefined;
  }
  try {
    return parseCachedKey(JSON.parse(raw));
  } catch {
    log('Ignoring an unreadable cached personal key.');
    return undefined;
  }
}

async function storeKey(context: vscode.ExtensionContext, endpoint: string, key: PersonalKey): Promise<void> {
  await context.secrets.store(secretName(endpoint), JSON.stringify(key));
}

async function issueKey(gateway: Gateway, interactive: boolean): Promise<IssuedKey | undefined> {
  const session = await acquireToken(interactive, resolveEntraConfig(bootstrapAuth(gateway.endpoint, gateway.bootstrap)));
  if (!session) {
    return undefined;
  }
  const key = await issuePersonalKey(gateway.url, gateway.personalKeyPath, session.accessToken, gateway.securityOptions);
  log(`Issued a personal key (key id ${key.key_id || 'unknown'}, expires ${key.expires_at}).`);
  return { key, account: session.account.label };
}

/**
 * The cached key with the projects its developer may name now, or `undefined`
 * when Agent Stream no longer accepts it (revoked, replaced or expired), in
 * which case it is dropped from the cache. A 403, such as for a developer whose
 * access is disabled, is thrown; when the key cannot be checked, it is kept as
 * cached.
 */
async function stillAccepted(
  context: vscode.ExtensionContext,
  gateway: Gateway,
  key: PersonalKey,
): Promise<PersonalKey | undefined> {
  let status;
  try {
    status = await checkPersonalKey(gateway.url, gateway.personalKeyPath, key, gateway.securityOptions);
  } catch (error) {
    if (error instanceof PersonalKeyError) {
      throw error;
    }
    logError('Could not check the cached personal key; keeping it', error);
    return key;
  }
  if (!status) {
    log('The cached personal key is no longer accepted; issuing a new one.');
    await context.secrets.delete(secretName(gateway.endpoint));
    return undefined;
  }
  const current = { ...key, ...status };
  if (JSON.stringify(current) !== JSON.stringify(key)) {
    await storeKey(context, gateway.endpoint, current);
  }
  return current;
}

function rememberedFolders(context: vscode.ExtensionContext): ConnectedFolder[] {
  const raw = context.globalState.get<unknown>(CONNECTED_FOLDERS_KEY);
  return Array.isArray(raw)
    ? raw.filter(
        (entry): entry is ConnectedFolder =>
          typeof entry?.fsPath === 'string' && typeof entry?.endpoint === 'string',
      )
    : [];
}

async function rememberFolder(context: vscode.ExtensionContext, fsPath: string, endpoint: string): Promise<void> {
  const others = rememberedFolders(context).filter((entry) => entry.fsPath !== fsPath);
  await context.globalState.update(CONNECTED_FOLDERS_KEY, [...others, { fsPath, endpoint }]);
}

async function readCommitted(fsPath: string): Promise<Record<string, unknown> | undefined> {
  try {
    return await readSettings(fsPath, COMMITTED_SETTINGS_PATH);
  } catch (error) {
    logError(`Ignoring ${COMMITTED_SETTINGS_PATH} in ${fsPath}`, error);
    return undefined;
  }
}

async function protect(fsPath: string): Promise<void> {
  if ((await protectFromGit(fsPath)) === 'excluded') {
    log(`Added ${LOCAL_SETTINGS_PATH} to the git exclude file for ${fsPath}.`);
  }
}

/** The checks that need no sign-in, so a folder that cannot take a key fails before one is issued. */
async function checkFolder(fsPath: string): Promise<void> {
  await assertWritableSettingsPath(fsPath);
  localEnv(await readSettings(fsPath, LOCAL_SETTINGS_PATH));
  await protect(fsPath);
}

async function writeFolder(fsPath: string, endpoint: string, key: PersonalKey, project?: string): Promise<void> {
  const committed = await readCommitted(fsPath);
  const local = await readSettings(fsPath, LOCAL_SETTINGS_PATH);
  const settings = mergeLocalSettings(local, committed, {
    baseUrl: endpoint,
    keyHeader: key.header,
    key: key.key,
    project,
  });
  await protect(fsPath);
  await writeLocalSettings(fsPath, settings);
  log(`Wrote ${LOCAL_SETTINGS_PATH} in ${fsPath}${project ? ` for project ${project}` : ''}.`);
}

function pointsAt(local: Record<string, unknown> | undefined, endpoint: string): boolean {
  return local !== undefined && sameBaseUrl(baseUrlFromSettings(local) ?? '', endpoint);
}

/** The open workspace folders connected to `endpoint` whose local settings still point at it. */
async function connectedFolders(context: vscode.ExtensionContext, endpoint: string): Promise<string[]> {
  const connected = new Set(
    rememberedFolders(context)
      .filter((entry) => entry.endpoint === endpoint)
      .map((entry) => entry.fsPath),
  );
  const result: string[] = [];
  for (const folder of vscode.workspace.workspaceFolders ?? []) {
    const fsPath = folder.uri.fsPath;
    if (folder.uri.scheme !== 'file' || !connected.has(fsPath)) {
      continue;
    }
    try {
      if (pointsAt(await readSettings(fsPath, LOCAL_SETTINGS_PATH), endpoint)) {
        result.push(fsPath);
      } else {
        log(`${fsPath} no longer points Claude Code at ${endpoint}; leaving it unchanged.`);
      }
    } catch (error) {
      logError(`Could not read ${LOCAL_SETTINGS_PATH} in ${fsPath}`, error);
    }
  }
  return result;
}

/**
 * Write `key` into each folder that does not carry it yet, keeping the
 * project already in the folder's local settings. Each write re-reads the
 * folder inside the key queue, so it never overwrites a newer write.
 */
async function syncFolders(folders: string[], endpoint: string, key: PersonalKey): Promise<void> {
  for (const fsPath of folders) {
    try {
      await serialized(async () => {
        const local = await readSettings(fsPath, LOCAL_SETTINGS_PATH);
        if (pointsAt(local, endpoint) && customHeaderValue(local, key.header) !== key.key) {
          await writeFolder(fsPath, endpoint, key, projectFromSettings(local));
        }
      });
    } catch (error) {
      logError(`Could not update the personal key in ${fsPath}`, error);
    }
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Ask once per session to reconnect; `reason` replaces the sign-in suggestion when signing in again would not help. */
function promptReconnect(reason?: string): void {
  if (reconnectPrompted) {
    return;
  }
  reconnectPrompted = true;
  const message =
    reason === undefined
      ? 'Agent Stream: the personal key Claude Code uses in this workspace needs renewing. Sign in again to renew it.'
      : `Agent Stream could not renew the personal key Claude Code uses in this workspace: ${reason}`;
  void vscode.window.showWarningMessage(message, 'Reconnect').then((choice) => {
    if (choice === 'Reconnect') {
      void vscode.commands.executeCommand(CONNECT_COMMAND);
    }
  });
}

/**
 * The key connected folders should carry: the cached one while Agent Stream
 * still accepts it and it is outside its renewal window, else a new one from a
 * silent sign-in. Falls back to the cached key when neither works.
 */
async function renewSilently(context: vscode.ExtensionContext, endpoint: string): Promise<PersonalKey | undefined> {
  let current = await cachedKey(context, endpoint);
  try {
    const gateway = await trustedGateway(endpoint);
    if (current && !needsRenewal(current)) {
      const accepted = await stillAccepted(context, gateway, current);
      if (accepted) {
        return accepted;
      }
      current = undefined;
    }
    const fresh = await issueKey(gateway, false);
    if (!fresh) {
      log('Renewing the personal key needs an interactive sign-in.');
      promptReconnect();
      return current;
    }
    await storeKey(context, endpoint, fresh.key);
    reconnectPrompted = false;
    return fresh.key;
  } catch (error) {
    logError('Could not renew the personal key', error);
    if (!current || hasExpired(current.expires_at)) {
      promptReconnect(error instanceof PersonalKeyError && error.status === 401 ? undefined : errorText(error));
    }
    return current;
  }
}

/**
 * Bring every open connected folder up to date with the cached key, renewing
 * it first with a silent sign-in when it is within its renewal window.
 */
async function refreshConnectedFolders(context: vscode.ExtensionContext): Promise<void> {
  const endpoint = accessPoint();
  if (!endpoint) {
    return;
  }
  const folders = await connectedFolders(context, endpoint);
  if (folders.length === 0) {
    return;
  }
  const key = await serialized(() => renewSilently(context, endpoint));
  if (key) {
    await syncFolders(folders, endpoint, key);
  }
}

/** Bring every open connected folder up to date with the cached key, without issuing one. */
async function syncFromCache(context: vscode.ExtensionContext): Promise<void> {
  const endpoint = accessPoint();
  if (!endpoint) {
    return;
  }
  const folders = await connectedFolders(context, endpoint);
  const key = folders.length > 0 ? await cachedKey(context, endpoint) : undefined;
  if (key) {
    await syncFolders(folders, endpoint, key);
  }
}

async function pickFolder(): Promise<vscode.WorkspaceFolder | undefined> {
  const folders = (vscode.workspace.workspaceFolders ?? []).filter((folder) => folder.uri.scheme === 'file');
  if (folders.length === 0) {
    throw new Error('Open a local folder first; Claude Code settings are written into it.');
  }
  if (folders.length === 1) {
    return folders[0];
  }
  const picked = await vscode.window.showQuickPick(
    folders.map((folder) => ({ label: folder.name, description: folder.uri.fsPath, folder })),
    { title: 'Agent Stream: connect Claude Code in which folder?', ignoreFocusOut: true },
  );
  return picked?.folder;
}

/** The project for the folder, `{}` for none, or `undefined` when the developer cancelled. */
async function pickProject(
  committed: Record<string, unknown> | undefined,
  local: Record<string, unknown> | undefined,
  key: PersonalKey,
): Promise<{ project?: PersonalKeyProject } | undefined> {
  const candidates = [
    { value: projectFromSettings(committed), source: COMMITTED_SETTINGS_PATH },
    { value: projectFromSettings(local), source: LOCAL_SETTINGS_PATH },
  ].filter((candidate): candidate is ProjectCandidate => candidate.value !== undefined);
  const { choice, warning } = chooseProject(candidates, key.projects, key.project_required);
  if (warning) {
    void vscode.window.showWarningMessage(`Agent Stream: ${warning}`);
  }
  if (choice.kind === 'none') {
    return {};
  }
  if (choice.kind === 'chosen') {
    return { project: choice.project };
  }
  const picked = await vscode.window.showQuickPick(
    choice.options.map((project) => ({
      label: displayable(project.name, MAX_NAME_LENGTH),
      description: displayable(project.id, MAX_NAME_LENGTH),
      project,
    })),
    {
      title: 'Agent Stream: which project is this workspace for?',
      placeHolder: 'Claude Code usage in this folder counts against the project you choose',
      matchOnDescription: true,
      ignoreFocusOut: true,
    },
  );
  return picked === undefined ? undefined : { project: picked.project };
}

/**
 * The key to write, reusing the cached one, with the projects its developer
 * may name now, while it is outside its renewal window and still accepted.
 */
async function obtainKey(
  context: vscode.ExtensionContext,
  gateway: Gateway,
): Promise<{ key: PersonalKey; issued: boolean; who: string }> {
  return serialized(async () => {
    const cached = await cachedKey(context, gateway.endpoint);
    const current = cached && !needsRenewal(cached) ? await stillAccepted(context, gateway, cached) : undefined;
    if (current) {
      return { key: current, issued: false, who: current.identity };
    }
    const fresh = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: 'Agent Stream: signing in for a personal key…' },
      () => issueKey(gateway, true),
    );
    if (!fresh) {
      throw new Error('Sign-in did not return a session.');
    }
    await storeKey(context, gateway.endpoint, fresh.key);
    reconnectPrompted = false;
    return { key: fresh.key, issued: true, who: fresh.account };
  });
}

function projectSummary(key: PersonalKey, project: PersonalKeyProject | undefined): string {
  if (key.projects === null) {
    return '';
  }
  return project ? `, project ${displayable(project.name, MAX_NAME_LENGTH)}` : ', no project';
}

async function connect(context: vscode.ExtensionContext): Promise<void> {
  const folder = await pickFolder();
  if (!folder) {
    return;
  }
  const fsPath = folder.uri.fsPath;
  const gateway = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: 'Agent Stream: contacting the IDE Surface…' },
    () => trustedGateway(),
  );
  await checkFolder(fsPath);
  const { key, issued, who } = await obtainKey(context, gateway);
  if (issued) {
    const others = (await connectedFolders(context, gateway.endpoint)).filter((other) => other !== fsPath);
    await syncFolders(others, gateway.endpoint, key);
  }
  const committed = await readCommitted(fsPath);
  const choice = await pickProject(committed, await readSettings(fsPath, LOCAL_SETTINGS_PATH), key);
  if (!choice) {
    return;
  }
  const declaredBaseUrl = baseUrlFromSettings(committed);
  if (declaredBaseUrl && !sameBaseUrl(declaredBaseUrl, gateway.endpoint)) {
    void vscode.window.showWarningMessage(
      `Agent Stream: ${COMMITTED_SETTINGS_PATH} points Claude Code at ${displayable(declaredBaseUrl)}; ` +
        `${LOCAL_SETTINGS_PATH} now overrides it with ${gateway.endpoint}.`,
    );
  }
  await serialized(() => writeFolder(fsPath, gateway.endpoint, key, choice.project?.id));
  await rememberFolder(context, fsPath, gateway.endpoint);
  const account = displayable(who, MAX_NAME_LENGTH);
  void vscode.window.showInformationMessage(
    `Agent Stream: Claude Code in "${folder.name}" is connected${account ? ` as ${account}` : ''}` +
      `${projectSummary(key, choice.project)}. Start a new Claude Code session there to use it.`,
  );
}

async function runConnect(context: vscode.ExtensionContext): Promise<void> {
  log('Connect Claude Code requested.');
  try {
    await connect(context);
  } catch (error) {
    logError('Connecting Claude Code failed', error);
    if (error instanceof MissingEndpointError) {
      const choice = await vscode.window.showErrorMessage(`Agent Stream: ${error.message}`, 'Open Settings');
      if (choice === 'Open Settings') {
        await vscode.commands.executeCommand('workbench.action.openSettings', 'agentStream.endpoint');
      }
      return;
    }
    const signInAgain =
      error instanceof PersonalKeyError && error.status === 401
        ? ' Sign in again with "Agent Stream: Sign in with Microsoft Entra ID", then connect again.'
        : '';
    const choice = await vscode.window.showErrorMessage(`Agent Stream: ${errorText(error)}${signInAgain}`, 'Show Logs');
    if (choice === 'Show Logs') {
      showLog();
    }
  }
}

export function registerClaudeCode(context: vscode.ExtensionContext): void {
  const refresh = () => {
    refreshConnectedFolders(context).catch((error) => logError('Refreshing Claude Code folders failed', error));
  };
  const timer = setInterval(refresh, REFRESH_INTERVAL_MS);
  context.subscriptions.push(
    vscode.commands.registerCommand(CONNECT_COMMAND, () => runConnect(context)),
    vscode.workspace.onDidChangeWorkspaceFolders(refresh),
    context.secrets.onDidChange((event) => {
      if (event.key.startsWith(KEY_SECRET_PREFIX)) {
        syncFromCache(context).catch((error) => logError('Updating Claude Code folders from the cached key failed', error));
      }
    }),
    { dispose: () => clearInterval(timer) },
  );
  refresh();
}
