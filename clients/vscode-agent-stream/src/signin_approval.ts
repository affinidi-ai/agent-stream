/**
 * Which Microsoft Entra tenant, app registration and scopes a sign-in may use.
 *
 * The IDE Surface bootstrap document (`GET {endpoint}/.well-known/agent-stream`)
 * is served by the Access Point, not written by the user. It may propose sign-in
 * identifiers, but it cannot choose them: identifiers it supplies are used only
 * after the user approved them for that Access Point, and a later change is asked
 * again. Values in the user's `agentStream.entra.*` settings are trusted as set.
 *
 * Kept free of the `vscode` module so it runs under `node --test`.
 */

export interface EntraConfig {
  tenantId?: string;
  clientId?: string;
  scopes: string[];
  /**
   * Set when any identifier came from an Access Point bootstrap: the token is
   * then acquired only after the user approved exactly these identifiers.
   */
  approval?: BootstrapSignIn;
}

/** Central sign-in identifiers pulled from an IDE Surface bootstrap document. */
export interface BootstrapAuth {
  /** Base URL of the Access Point that published the bootstrap. */
  accessPoint: string;
  tenantId?: string;
  clientId?: string;
  scopes?: string[];
}

/** The sign-in identifiers a bootstrap supplied, as the user approves them. */
export interface SignInTarget {
  tenantId?: string;
  clientId?: string;
  scopes: string[];
}

/** Identifiers an Access Point's bootstrap supplied for one sign-in. */
export interface BootstrapSignIn {
  /** Base URL of the Access Point that published the bootstrap. */
  accessPoint: string;
  /** `sign-in` for the Access Point token, `upstream:<slot id>` for an upstream slot. */
  slot: string;
  target: SignInTarget;
}

/** The slot name of the token sent to the Access Point itself. */
export const ACCESS_POINT_SLOT = 'sign-in';

/**
 * Drop scope entries that steer the sign-in on their own: VS Code's Microsoft
 * provider reads `VSCODE_*` entries (such as `VSCODE_TENANT:` and
 * `VSCODE_CLIENT_ID:`) as sign-in modifiers, not as scopes.
 */
export function withoutSignInModifiers(scopes: string[]): string[] {
  return scopes.filter((scope) => !/^\s*VSCODE_/i.test(scope));
}

function cleanScopes(scopes: string[] | undefined): string[] {
  return withoutSignInModifiers((scopes ?? []).map((s) => s.trim()).filter((s) => s.length > 0));
}

/**
 * The approval a bootstrap-supplied sign-in needs, or `undefined` when the
 * bootstrap supplied no identifier this sign-in uses.
 */
export function bootstrapSignIn(accessPoint: string, slot: string, target: SignInTarget): BootstrapSignIn | undefined {
  if (!target.tenantId && !target.clientId && target.scopes.length === 0) {
    return undefined;
  }
  return { accessPoint, slot, target };
}

/**
 * Merge the user's `agentStream.entra.*` settings with an Access Point
 * bootstrap. A setting wins over the bootstrap field by field; whatever the
 * bootstrap fills in is carried as `approval` for the user to confirm.
 */
export function mergeEntraConfig(manual: EntraConfig, bootstrap?: BootstrapAuth): EntraConfig {
  const tenantId = manual.tenantId ? undefined : bootstrap?.tenantId?.trim() || undefined;
  const clientId = manual.clientId ? undefined : bootstrap?.clientId?.trim() || undefined;
  const scopes = manual.scopes.length > 0 ? [] : cleanScopes(bootstrap?.scopes);
  return {
    tenantId: manual.tenantId ?? tenantId,
    clientId: manual.clientId ?? clientId,
    scopes: manual.scopes.length > 0 ? manual.scopes : scopes,
    approval: bootstrap ? bootstrapSignIn(bootstrap.accessPoint, ACCESS_POINT_SLOT, { tenantId, clientId, scopes }) : undefined,
  };
}

/** Where the user's approval of `request` is remembered. */
export function approvalKey(request: BootstrapSignIn): string {
  return `agentStream.approvedSignIn:${request.slot}@${request.accessPoint}`;
}

function sameIdentifier(a: string | undefined, b: string | undefined): boolean {
  return (a ?? '').trim().toLowerCase() === (b ?? '').trim().toLowerCase();
}

function sameScopes(a: string[], b: string[]): boolean {
  const left = [...a].sort();
  const right = [...b].sort();
  return left.length === right.length && left.every((scope, i) => scope === right[i]);
}

/** True when `approved` is exactly the target `request` asks for. */
export function isApproved(request: BootstrapSignIn, approved: SignInTarget | undefined): boolean {
  return (
    approved !== undefined &&
    Array.isArray(approved.scopes) &&
    sameIdentifier(approved.tenantId, request.target.tenantId) &&
    sameIdentifier(approved.clientId, request.target.clientId) &&
    sameScopes(approved.scopes, request.target.scopes)
  );
}

/** The question shown to the user before a bootstrap-supplied sign-in. */
export function approvalMessage(
  request: BootstrapSignIn,
  previouslyApproved?: SignInTarget,
): { message: string; detail: string } {
  const { target } = request;
  const upstream = request.slot.startsWith('upstream:');
  const lines = [
    upstream
      ? `The Agent Stream Access Point at ${request.accessPoint} asks for a separate Microsoft sign-in ` +
        `(upstream slot "${request.slot.slice('upstream:'.length)}"). That token is forwarded through the Access Point.`
      : `The Agent Stream Access Point at ${request.accessPoint} asks to sign you in to Microsoft Entra ID. ` +
        'That token is sent to the Access Point.',
    '',
    `Tenant: ${target.tenantId ?? '(from your settings or the default)'}`,
    `App registration (client ID): ${target.clientId ?? '(from your settings or the VS Code default)'}`,
    `Scopes: ${target.scopes.length > 0 ? target.scopes.join(', ') : '(from your settings)'}`,
    '',
    'Allow only if your organisation runs this Access Point and you recognise this tenant and app. ' +
      'To pin them yourself, set agentStream.entra.tenantId, agentStream.entra.clientId and agentStream.entra.scopes.',
  ];
  if (previouslyApproved) {
    lines.push('', 'These differ from what you approved for this Access Point before.');
  }
  return {
    message: upstream ? 'Allow this upstream sign-in?' : 'Allow this Agent Stream sign-in?',
    detail: lines.join('\n'),
  };
}
