import * as vscode from 'vscode';

import { acquireToken, resolveEntraConfig } from './auth';
import { IdeBootstrap, accessPoint, allowLocalEndpoints, fetchBootstrap } from './catalog';
import {
  COMMITTED_SETTINGS_PATH,
  LOCAL_SETTINGS_PATH,
  protectFromGit,
  readSettings,
  writeLocalSettings,
} from './claude_code_files';
import {
  PersonalKey,
  baseUrlFromSettings,
  chooseProject,
  customHeaderValue,
  hasExpired,
  mergeLocalSettings,
  needsRenewal,
  normalizeProjectName,
  parsePersonalKey,
  projectFromSettings,
  sameBaseUrl,
} from './claude_code_settings';
import { log, logError, showLog } from './log';
import { assertHttpsOrLoopback, issuePersonalKey } from './personal_key';
import { bootstrapAuth } from './provider';
import { EndpointSecurityOptions, validateEndpointBase } from './security';

/**
 * Connects Claude Code in a workspace folder to the IDE Surface configured in
 * `agentStream.endpoint`: signs the developer in, obtains a personal key, and
 * writes the endpoint, key and project into the folder's
 * `.claude/settings.local.json`. The key is cached in SecretStorage per
 * endpoint and renewed when the extension activates in a connected folder.
 */

export const CONNECT_COMMAND = 'agent-stream.connectClaudeCode';
const KEY_SECRET_PREFIX = 'agentStream.claudeCode.personalKey:';
const CONNECTED_FOLDERS_KEY = 'agentStream.claudeCode.connectedFolders';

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

interface OpenConnectedFolder {
  fsPath: string;
  local: Record<string, unknown>;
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
  const raw = await context.secrets.get(`${KEY_SECRET_PREFIX}${endpoint}`);
  if (!raw) {
    return undefined;
  }
  try {
    return parsePersonalKey(JSON.parse(raw));
  } catch {
    log('Ignoring an unreadable cached personal key.');
    return undefined;
  }
}

async function storeKey(context: vscode.ExtensionContext, endpoint: string, key: PersonalKey): Promise<void> {
  await context.secrets.store(`${KEY_SECRET_PREFIX}${endpoint}`, JSON.stringify(key));
}

async function issueKey(gateway: Gateway, interactive: boolean): Promise<PersonalKey | undefined> {
  const session = await acquireToken(interactive, resolveEntraConfig(bootstrapAuth(gateway.bootstrap)));
  if (!session) {
    return undefined;
  }
  const key = await issuePersonalKey(gateway.url, gateway.personalKeyPath, session.accessToken, gateway.securityOptions);
  log(`Issued a personal key (key id ${key.key_id || 'unknown'}, expires ${key.expires_at}).`);
  return key;
}

function connectedFolders(context: vscode.ExtensionContext): ConnectedFolder[] {
  const raw = context.globalState.get<unknown>(CONNECTED_FOLDERS_KEY);
  return Array.isArray(raw)
    ? raw.filter(
        (entry): entry is ConnectedFolder =>
          typeof entry?.fsPath === 'string' && typeof entry?.endpoint === 'string',
      )
    : [];
}

async function rememberFolder(context: vscode.ExtensionContext, fsPath: string, endpoint: string): Promise<void> {
  const others = connectedFolders(context).filter((entry) => entry.fsPath !== fsPath);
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

async function writeFolder(fsPath: string, endpoint: string, key: PersonalKey, project?: string): Promise<void> {
  const committed = await readCommitted(fsPath);
  const local = await readSettings(fsPath, LOCAL_SETTINGS_PATH);
  const settings = mergeLocalSettings(local, committed, {
    baseUrl: endpoint,
    keyHeader: key.header,
    key: key.key,
    project,
  });
  const protection = await protectFromGit(fsPath);
  if (protection === 'excluded') {
    log(`Added ${LOCAL_SETTINGS_PATH} to the git exclude file for ${fsPath}.`);
  }
  await writeLocalSettings(fsPath, settings);
  log(`Wrote ${LOCAL_SETTINGS_PATH} in ${fsPath}${project ? ` for project ${project}` : ''}.`);
}

async function openConnectedFolders(context: vscode.ExtensionContext, endpoint: string): Promise<OpenConnectedFolder[]> {
  const connected = new Set(
    connectedFolders(context)
      .filter((entry) => entry.endpoint === endpoint)
      .map((entry) => entry.fsPath),
  );
  const result: OpenConnectedFolder[] = [];
  for (const folder of vscode.workspace.workspaceFolders ?? []) {
    const fsPath = folder.uri.fsPath;
    if (folder.uri.scheme !== 'file' || !connected.has(fsPath)) {
      continue;
    }
    try {
      const local = await readSettings(fsPath, LOCAL_SETTINGS_PATH);
      if (local && sameBaseUrl(baseUrlFromSettings(local) ?? '', endpoint)) {
        result.push({ fsPath, local });
      } else {
        log(`${fsPath} no longer points Claude Code at ${endpoint}; leaving it unchanged.`);
      }
    } catch (error) {
      logError(`Could not read ${LOCAL_SETTINGS_PATH} in ${fsPath}`, error);
    }
  }
  return result;
}

async function syncFolders(folders: OpenConnectedFolder[], endpoint: string, key: PersonalKey): Promise<void> {
  for (const folder of folders) {
    if (customHeaderValue(folder.local, key.header) === key.key) {
      continue;
    }
    try {
      const project = normalizeProjectName(projectFromSettings(folder.local) ?? '');
      await writeFolder(folder.fsPath, endpoint, key, project);
    } catch (error) {
      logError(`Could not update the personal key in ${folder.fsPath}`, error);
    }
  }
}

function promptReconnect(): void {
  if (reconnectPrompted) {
    return;
  }
  reconnectPrompted = true;
  void vscode.window
    .showWarningMessage(
      'Agent Stream: the personal key Claude Code uses in this workspace needs renewing. Sign in again to renew it.',
      'Reconnect',
    )
    .then((choice) => {
      if (choice === 'Reconnect') {
        void vscode.commands.executeCommand(CONNECT_COMMAND);
      }
    });
}

async function renewSilently(context: vscode.ExtensionContext, endpoint: string): Promise<PersonalKey | undefined> {
  const current = await cachedKey(context, endpoint);
  if (current && !needsRenewal(current.expires_at)) {
    return current;
  }
  try {
    const fresh = await issueKey(await trustedGateway(endpoint), false);
    if (!fresh) {
      log('Renewing the personal key needs an interactive sign-in.');
      promptReconnect();
      return current;
    }
    await storeKey(context, endpoint, fresh);
    return fresh;
  } catch (error) {
    logError('Could not renew the personal key', error);
    if (!current || hasExpired(current.expires_at)) {
      promptReconnect();
    }
    return current;
  }
}

/**
 * Bring every open connected folder up to date with the cached key, renewing
 * it first with a silent sign-in when it expires within the renewal window.
 */
async function refreshConnectedFolders(context: vscode.ExtensionContext): Promise<void> {
  const endpoint = accessPoint();
  if (!endpoint) {
    return;
  }
  const folders = await openConnectedFolders(context, endpoint);
  if (folders.length === 0) {
    return;
  }
  const key = await serialized(() => renewSilently(context, endpoint));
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
  projects: string[],
): Promise<{ project?: string } | undefined> {
  const choice = chooseProject(undefined, projectFromSettings(committed), projects);
  if (choice.kind === 'none') {
    return {};
  }
  if (choice.kind === 'ask') {
    const picked = await vscode.window.showQuickPick(choice.options, {
      title: 'Agent Stream: which project is this workspace for?',
      placeHolder: 'Claude Code usage in this folder counts against the project you choose',
      ignoreFocusOut: true,
    });
    return picked === undefined ? undefined : { project: picked };
  }
  if (!choice.listed) {
    void vscode.window.showWarningMessage(
      `Agent Stream: project "${choice.project}" is not one of your projects (${projects.join(', ')}); ` +
        'the gateway refuses requests that name it.',
    );
  }
  return { project: choice.project };
}

async function obtainKey(
  context: vscode.ExtensionContext,
  gateway: Gateway,
): Promise<{ key: PersonalKey; issued: boolean }> {
  return serialized(async () => {
    const cached = await cachedKey(context, gateway.endpoint);
    if (cached && !needsRenewal(cached.expires_at)) {
      return { key: cached, issued: false };
    }
    const fresh = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: 'Agent Stream: signing in for a personal key…' },
      () => issueKey(gateway, true),
    );
    if (!fresh) {
      throw new Error('Sign-in did not return a session.');
    }
    await storeKey(context, gateway.endpoint, fresh);
    return { key: fresh, issued: true };
  });
}

async function connect(context: vscode.ExtensionContext): Promise<void> {
  const gateway = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: 'Agent Stream: contacting the IDE Surface…' },
    () => trustedGateway(),
  );
  const { key, issued } = await obtainKey(context, gateway);
  const folder = await pickFolder();
  if (!folder) {
    return;
  }
  const fsPath = folder.uri.fsPath;
  const committed = await readCommitted(fsPath);
  const choice = await pickProject(committed, key.projects);
  if (!choice) {
    return;
  }
  const declaredBaseUrl = baseUrlFromSettings(committed);
  if (declaredBaseUrl && !sameBaseUrl(declaredBaseUrl, gateway.endpoint)) {
    void vscode.window.showWarningMessage(
      `Agent Stream: ${COMMITTED_SETTINGS_PATH} points Claude Code at ${declaredBaseUrl}; ` +
        `${LOCAL_SETTINGS_PATH} now overrides it with ${gateway.endpoint}.`,
    );
  }
  await writeFolder(fsPath, gateway.endpoint, key, choice.project);
  await rememberFolder(context, fsPath, gateway.endpoint);
  if (issued) {
    const others = (await openConnectedFolders(context, gateway.endpoint)).filter((f) => f.fsPath !== fsPath);
    await syncFolders(others, gateway.endpoint, key);
  }
  const who = key.identity ? ` as ${key.identity}` : '';
  const project = choice.project ? `, project ${choice.project}` : ', no project';
  void vscode.window.showInformationMessage(
    `Agent Stream: Claude Code in "${folder.name}" is connected${who}${project}. ` +
      'Start a new Claude Code session there to use it.',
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
    const choice = await vscode.window.showErrorMessage(
      `Agent Stream: ${error instanceof Error ? error.message : String(error)}`,
      'Show Logs',
    );
    if (choice === 'Show Logs') {
      showLog();
    }
  }
}

export function registerClaudeCode(context: vscode.ExtensionContext): void {
  const refresh = () => {
    refreshConnectedFolders(context).catch((error) => logError('Refreshing Claude Code folders failed', error));
  };
  context.subscriptions.push(
    vscode.commands.registerCommand(CONNECT_COMMAND, () => runConnect(context)),
    vscode.workspace.onDidChangeWorkspaceFolders(refresh),
  );
  refresh();
}
