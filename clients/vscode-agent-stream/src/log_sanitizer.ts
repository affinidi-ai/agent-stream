/** Longest message examined. Anything longer is cut first, so no pattern ever runs over an unbounded string. */
const MAX_MESSAGE_CHARS = 8000;

const CONTROL_CHARACTERS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const CRLF = /[\r\n]/g;
// A scheme word followed by its credential, whatever separates them (a space, a tab, %20 or +).
// The words are also ordinary English, so a value is taken only when it can be a credential:
// 8 characters or more after Bearer or Basic, which leaves "bearer token" and "Basic setup" as
// they are, and after Token a value of 16 characters or more with a digit in it, which leaves
// "Token refresh failed" and "no upstream token is obtained" as they are. A header names its
// credential whatever it looks like (AUTH_HEADER).
const SCHEME_SEPARATOR = '(?:[ \\t\\u00a0]|%20|\\+){1,8}';
const BEARER_OR_BASIC = new RegExp(`(?<![A-Za-z0-9_-])(Bearer|Basic)${SCHEME_SEPARATOR}([A-Za-z0-9._~+\\/-]{8,4096}=*)`, 'gi');
const TOKEN_SCHEME = new RegExp(`(?<![A-Za-z0-9_-])(Token)${SCHEME_SEPARATOR}([A-Za-z0-9._~+\\/-]{16,4096}=*)`, 'gi');
const AUTH_HEADER = /(?<![A-Za-z0-9_-])(Authorization|Proxy-Authorization|X-Agent-Stream-Upstream-Authorization)\s{0,8}(?:[:=]|%3[ad])\s{0,8}(?:(?:Bearer|Basic|Token)\s{1,8})?([^,;\s]{1,4096})/gi;
const SECRET_HEADER = /(?<![A-Za-z0-9_-])(X-Api-Key|Api-Key|ApiKey|X-Agent-Stream-Key|Ocp-Apim-Subscription-Key|Cookie|Set-Cookie)\s{0,8}(?:[:=]|%3[ad])\s{0,8}([^\r\n]{1,4096})/gi;
// An Agent Stream personal key, wherever it appears.
const PERSONAL_KEY = /assec_[A-Za-z0-9_-]{1,4096}/g;
// Cannot start in the middle of a run of token characters, so a long run is scanned once, not once per "eyJ".
const JWT = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,4096}/g;
const SENSITIVE_QUERY_KEYS = /^(access_token|api[-_]?key|apikey|authorization|client_secret|client_assertion|assertion|code|id_token|password|refresh_token|secret|sig|signature|token|x-api-key)$/i;
// Names under which a credential travels, in snake, kebab and camel case.
const SENSITIVE_NAME = '(?:access|id|refresh|session|auth|bearer|x-ms)?[-_]?token|api[-_]?key|x-api-key|client[-_]?(?:secret|assertion)|authorization|password|passwd|pwd|secret|assertion|signature|sig|private[-_]?key|samlresponse|session[-_]?id';
const SENSITIVE_FIELD = new RegExp(`(?<![A-Za-z0-9_-])(["']?)(${SENSITIVE_NAME})(\\1)\\s{0,8}(?:[:=]|%3[ad])\\s{0,8}("[^"]{0,4096}"|'[^']{0,4096}'|[^,;&\\s}]{1,4096})`, 'gi');
// The same inside a JSON document that is itself quoted in another: \"access_token\":\"...\".
const ESCAPED_FIELD = new RegExp(`\\\\"(${SENSITIVE_NAME})\\\\"\\s{0,8}:\\s{0,8}\\\\"[^"\\\\]{0,4096}\\\\"`, 'gi');

function redactSensitiveUrl(raw: string): string {
  try {
    const parsed = new URL(raw);
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? '[redacted]' : '';
      parsed.password = parsed.password ? '[redacted]' : '';
    }
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEYS.test(key)) {
        parsed.searchParams.set(key, '[redacted]');
      }
    }
    // A sign-in redirect carries its tokens after the "#".
    if (/[=]/.test(parsed.hash)) {
      parsed.hash = '#[redacted]';
    }
    return parsed.toString();
  } catch {
    // Not readable as an address (a bad port, a broken host): what could carry a credential is
    // dropped instead of being logged as it came. The user part ends at the last "@" before
    // the path; everything from "?" or "#" on is left out.
    const cut = raw.search(/[?#]/);
    const start = cut === -1 ? raw : raw.slice(0, cut);
    const slash = start.indexOf('/', start.indexOf('//') + 2);
    const host = slash === -1 ? start : start.slice(0, slash);
    const at = host.lastIndexOf('@');
    const safe = at === -1 ? start : `${host.slice(0, host.indexOf('//') + 2)}[redacted]@${host.slice(at + 1)}${slash === -1 ? '' : start.slice(slash)}`;
    return cut === -1 ? safe : `${safe}?[redacted]`;
  }
}

export function sanitizeLogMessage(message: string): string {
  const text = typeof message === 'string' ? message : String(message);
  const bounded = text.length > MAX_MESSAGE_CHARS ? `${text.slice(0, MAX_MESSAGE_CHARS)} …[${text.length - MAX_MESSAGE_CHARS} more characters not logged]` : text;
  return bounded
    .replace(AUTH_HEADER, '$1: [redacted]')
    .replace(BEARER_OR_BASIC, '$1 [redacted]')
    .replace(TOKEN_SCHEME, (match: string, word: string, value: string) => (/[0-9]/.test(value) ? `${word} [redacted]` : match))
    .replace(SECRET_HEADER, '$1: [redacted]')
    .replace(JWT, '[redacted-jwt]')
    .replace(PERSONAL_KEY, '[redacted]')
    .replace(/https?:\/\/[^\s)]{1,4096}/gi, redactSensitiveUrl)
    .replace(ESCAPED_FIELD, '\\"$1\\": \\"[redacted]\\"')
    .replace(SENSITIVE_FIELD, (_match, keyOpen: string, key: string, keyClose: string, value: string) => {
      const quote = value.startsWith('"') ? '"' : value.startsWith("'") ? "'" : '';
      return `${keyOpen}${key}${keyClose}: ${quote}[redacted]${quote}`;
    })
    .replace(CRLF, (ch) => (ch === '\r' ? '\\r' : '\\n'))
    .replace(CONTROL_CHARACTERS, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}
