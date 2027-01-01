import * as vscode from 'vscode';

import { log, detailedLog } from './log';
import { byAllowedService, namedScopePrefixes, remoteIdentifier, remoteScopes, scopePrefixes } from './remote_values';
import {
  BootstrapAuth,
  BootstrapSignIn,
  EntraConfig,
  SignInTarget,
  approvalKey,
  approvalMessage,
  isApproved,
  mergeEntraConfig,
} from './signin_approval';

/**
 * Microsoft Entra ID (Azure AD) token acquisition via VS Code's built-in
 * `microsoft` authentication provider.
 *
 * The access token is passed as the bearer to the Agent Stream surface, which
 * validates it against a JWT verification strategy and resolves the caller to a
 * Member (for quotas/attribution) and to OPA (`input.source_auth.claims.*`).
 */

export type { BootstrapAuth, EntraConfig } from './signin_approval';

/** Where approved bootstrap sign-ins are remembered (the extension's global state). */
let approvals: vscode.Memento | undefined;

/** Remember approved bootstrap sign-ins in `store` (call once on activation). */
export function initSignInApprovals(store: vscode.Memento): void {
  approvals = store;
}

/** Read the Entra settings from the `agentStream.entra.*` configuration. */
export function readEntraConfig(): EntraConfig {
  const cfg = vscode.workspace.getConfiguration('agentStream');
  const tenantId = cfg.inspect<string>('entra.tenantId')?.globalValue?.trim() || undefined;
  const clientId = cfg.inspect<string>('entra.clientId')?.globalValue?.trim() || undefined;
  const configured = cfg.inspect<string[]>('entra.scopes')?.globalValue;
  const scopes = (Array.isArray(configured) ? configured : [])
    .filter((s): s is string => typeof s === 'string')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return { tenantId, clientId, scopes };
}

export { remoteIdentifier, remoteScopes } from './remote_values';

/**
 * The services a surface may ask the sign-in for: `agentStream.entra.allowedScopePrefixes`,
 * from the person's own machine-level settings, or the default (an application's own
 * identifier, `api://`). Scopes the person set themselves are not limited by this.
 */
export function allowedScopePrefixes(): string[] {
  const cfg = vscode.workspace.getConfiguration('agentStream');
  return scopePrefixes(cfg.inspect<string[]>('entra.allowedScopePrefixes')?.globalValue);
}

/**
 * The services a model's second sign-in (an upstream slot) may be requested for: those the
 * person named in full in their own `agentStream.entra.allowedScopePrefixes`. Not the default,
 * and not a bare `api://`, which cover the surface's own sign-in only.
 */
export function upstreamScopePrefixes(): string[] {
  const cfg = vscode.workspace.getConfiguration('agentStream');
  return namedScopePrefixes(cfg.inspect<string[]>('entra.allowedScopePrefixes')?.globalValue);
}

/**
 * Scopes a surface published, less any whose service is not on the allowed list. What was
 * left out is logged by name, so a person can see why a sign-in or a model did not work.
 */
export function surfaceScopes(published: unknown, what: string): string[] {
  const { allowed, refused } = byAllowedService(remoteScopes(published), allowedScopePrefixes());
  if (refused.length > 0) {
    log(
      `${what}: ${refused.length} scope(s) the surface published were not requested, because their service is not in ` +
        `"agentStream.entra.allowedScopePrefixes": ${refused.join(', ')}.`,
    );
  }
  return allowed;
}

/**
 * Resolve the effective Entra config used to acquire a token.
 *
 * Manual `agentStream.entra.*` settings are per-user **overrides** and take
 * precedence; any field left unset falls back to the surface's central
 * bootstrap values. This is what lets a client sign in from the Access Point
 * URL alone. Bootstrap values are proposals: `acquireToken` uses them only
 * after the user approved them for that Access Point.
 */
export function resolveEntraConfig(bootstrap?: BootstrapAuth): EntraConfig {
  const manual = readEntraConfig();
  // What the surface published is checked here as well as where it is fetched: nothing from it
  // is trusted to have the right type, and none of it is passed on as a sign-in modifier. What
  // the checked bootstrap fills in is then carried for the person to approve (see acquireToken).
  const checked = bootstrap && {
    accessPoint: bootstrap.accessPoint,
    tenantId: remoteIdentifier(bootstrap.tenantId),
    clientId: remoteIdentifier(bootstrap.clientId),
    scopes: manual.scopes.length > 0 ? [] : surfaceScopes(bootstrap.scopes, 'Sign-in'),
  };
  return mergeEntraConfig(manual, checked);
}

const ALLOW = 'Allow';

/**
 * Whether the user approved the identifiers an Access Point bootstrap supplied.
 * An approval is kept per Access Point and slot, and is asked again when the
 * bootstrap changes them. A silent probe never asks.
 */
async function bootstrapSignInApproved(request: BootstrapSignIn, interactive: boolean): Promise<boolean> {
  const key = approvalKey(request);
  const approved = approvals?.get<SignInTarget>(key);
  if (isApproved(request, approved)) {
    return true;
  }
  if (!interactive) {
    log(`Sign-in identifiers from ${request.accessPoint} (${request.slot}) are not approved yet; not asking in a silent probe.`);
    return false;
  }
  const { message, detail } = approvalMessage(request, approved);
  const choice = await vscode.window.showWarningMessage(message, { modal: true, detail }, ALLOW);
  if (choice !== ALLOW) {
    log(`Sign-in identifiers from ${request.accessPoint} (${request.slot}) were not approved.`);
    return false;
  }
  await approvals?.update(key, request.target);
  log(`Sign-in identifiers from ${request.accessPoint} (${request.slot}) approved.`);
  return true;
}

/**
 * Build the scope list for `authentication.getSession`.
 *
 * The built-in Microsoft provider understands two special scope modifiers that
 * must appear *before* the real API scopes:
 *   - `VSCODE_TENANT:<tenant-id>`   — target a specific tenant
 *   - `VSCODE_CLIENT_ID:<client-id>` — use a custom app registration
 */
export function buildScopeList(cfg: EntraConfig): string[] {
  const modifiers: string[] = [];
  if (cfg.tenantId) {
    modifiers.push(`VSCODE_TENANT:${cfg.tenantId}`);
  }
  if (cfg.clientId) {
    modifiers.push(`VSCODE_CLIENT_ID:${cfg.clientId}`);
  }
  return [...modifiers, ...cfg.scopes];
}

/**
 * Acquire an Entra access token.
 *
 * @param interactive when `true`, VS Code may prompt the user to sign in; when
 *   `false`, only an existing cached session is returned (no UI).
 * @param config the effective Entra config to use (manual settings merged with
 *   the surface bootstrap). Defaults to the manual `agentStream.entra.*`
 *   settings when omitted.
 * @returns the session, or `undefined` when not signed in (silent mode), when
 *   no scopes are available (silent mode), or when bootstrap-supplied identifiers
 *   are not approved yet (silent mode).
 * @throws when interactive and no scopes are available, or when the user does
 *   not approve bootstrap-supplied identifiers.
 */
export async function acquireToken(
  interactive: boolean,
  config?: EntraConfig,
): Promise<vscode.AuthenticationSession | undefined> {
  const cfg = config ?? readEntraConfig();
  if (cfg.scopes.length === 0) {
    log(
      'No Entra scopes available (the IDE Surface published none and ' +
        '"agentStream.entra.scopes" is unset).',
    );
    if (interactive) {
      throw new Error(
        'No sign-in scopes available. Configure Client sign-in on the IDE Surface, ' +
          'or set "agentStream.entra.scopes" (e.g. "api://<api-app-id>/access_as_user").',
      );
    }
    return undefined;
  }
  if (cfg.approval && !(await bootstrapSignInApproved(cfg.approval, interactive))) {
    if (interactive) {
      throw new Error(
        `Sign-in was not approved: the Access Point at ${cfg.approval.accessPoint} proposed the tenant, ` +
          'app registration or scopes. Approve them, or set agentStream.entra.* yourself.',
      );
    }
    return undefined;
  }
  const scopeList = buildScopeList(cfg);
  log(`Acquiring Entra token (interactive=${interactive}, scopes=[${scopeList.join(', ')}]).`);
  const session = await vscode.authentication.getSession(
    'microsoft',
    scopeList,
    interactive ? { createIfNone: true } : { silent: true },
  );
  log(
    session
      ? `Entra token acquired${detailedLog() ? ` for ${session.account.label}` : ''}.`
      : 'No cached Entra session available (not signed in).',
  );
  return session;
}
