import { lookup as dnsLookup } from 'dns/promises';
import { BlockList, isIP } from 'net';

export interface EndpointSecurityOptions {
  allowLocalDevelopment?: boolean;
  lookup?: (hostname: string) => Promise<Array<{ address: string }>>;
}

export interface TimeoutOptions {
  timeoutMs: number;
  signal?: AbortSignal;
}

// Checked as addresses, never as text: an address can be written in many ways, and the URL
// parser rewrites some of them (an IPv4-mapped IPv6 address comes back in hexadecimal).
const CLOUD_METADATA = new BlockList();
for (const address of ['169.254.169.254', '169.254.170.2', '192.0.0.192', '100.100.100.200']) {
  CLOUD_METADATA.addAddress(address, 'ipv4');
}
CLOUD_METADATA.addAddress('168.63.129.16', 'ipv4'); // the Azure host agent
CLOUD_METADATA.addAddress('fd00:ec2::254', 'ipv6');

// Unspecified, private, loopback and link-local ranges.
const PRIVATE_OR_LOCAL = new BlockList();
// Also shared address space (100.64/10), protocol assignments (192.0.0/24), benchmarking (198.18/15),
// and multicast and reserved space (224/3): none of them is a public surface.
for (const [network, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]] as Array<[string, number]>) {
  PRIVATE_OR_LOCAL.addSubnet(network, bits, 'ipv4');
}
PRIVATE_OR_LOCAL.addAddress('::', 'ipv6');
PRIVATE_OR_LOCAL.addAddress('::1', 'ipv6');
PRIVATE_OR_LOCAL.addSubnet('fc00::', 7, 'ipv6');
PRIVATE_OR_LOCAL.addSubnet('fe80::', 10, 'ipv6');
PRIVATE_OR_LOCAL.addSubnet('fec0::', 10, 'ipv6'); // site-local (deprecated)
PRIVATE_OR_LOCAL.addSubnet('ff00::', 8, 'ipv6'); // multicast

const CLOUD_METADATA_HOSTS = new Set([
  'metadata',
  'metadata.google.internal',
]);

function defaultLookup(hostname: string): Promise<Array<{ address: string }>> {
  return dnsLookup(hostname, { all: true });
}

function stripIpv6Brackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function normalizeHostname(host: string): string {
  return stripIpv6Brackets(host).replace(/\.$/, '').toLowerCase();
}

/** The eight 16-bit groups of an IPv6 address, or undefined when the text is not one. */
function ipv6Groups(address: string): number[] | undefined {
  let text = address;
  const dotted = /^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (dotted) {
    const o = dotted.slice(2).map(Number);
    if (o.some((n) => n > 255)) {
      return undefined;
    }
    text = `${dotted[1]}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) {
    return undefined;
  }
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (missing < 0) {
    return undefined;
  }
  const groups = [...head, ...Array<string>(missing).fill('0'), ...tail].map((g) => (/^[0-9a-f]{1,4}$/i.test(g) ? parseInt(g, 16) : NaN));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g)) ? groups : undefined;
}

/**
 * The IPv4 address an IPv6 address stands for, when it carries one: IPv4-mapped (::ffff:a.b.c.d),
 * the deprecated IPv4-compatible form (::a.b.c.d), NAT64 (64:ff9b::/96) and 6to4 (2002::/16).
 * A connection to any of these can end at that IPv4 address.
 */
function embeddedIpv4(address: string): string | undefined {
  const g = ipv6Groups(address);
  if (!g) {
    return undefined;
  }
  const dotted = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  const zero = (n: number) => g.slice(0, n).every((x) => x === 0);
  if (zero(5) && g[5] === 0xffff) {
    return dotted(g[6], g[7]);
  }
  if (zero(6) && (g[6] !== 0 || g[7] > 1)) {
    return dotted(g[6], g[7]);
  }
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
    return dotted(g[6], g[7]);
  }
  if (g[0] === 0x2002) {
    return dotted(g[1], g[2]);
  }
  return undefined;
}

/** Is the address in the list, as itself or as the IPv4 address it stands for? Anything that is not an address counts as listed. */
function inList(list: BlockList, address: string): boolean {
  const normalized = stripIpv6Brackets(address).toLowerCase();
  const version = isIP(normalized);
  try {
    if (version === 4) {
      return list.check(normalized, 'ipv4');
    }
    if (version === 6) {
      const inner = embeddedIpv4(normalized);
      return list.check(normalized, 'ipv6') || (inner !== undefined && list.check(inner, 'ipv4'));
    }
  } catch {
    return true; // an address form the checker cannot read (a zone id, for instance) is refused
  }
  return true;
}

function isCloudMetadataAddress(address: string): boolean {
  // Not an address at all is not "metadata"; it is refused by the private-or-local check instead.
  return isIP(stripIpv6Brackets(address).toLowerCase()) !== 0 && inList(CLOUD_METADATA, address);
}

function isPrivateOrLocalAddress(address: string): boolean {
  return inList(PRIVATE_OR_LOCAL, address);
}

function isBlockedHostname(hostname: string): boolean {
  const host = normalizeHostname(hostname);
  return CLOUD_METADATA_HOSTS.has(host) || host === 'localhost' || host.endsWith('.localhost');
}

function endpointError(message: string): Error {
  return new Error(`Unsafe Agent Stream endpoint: ${message}`);
}

export async function validateEndpointBase(
  raw: string,
  options: EndpointSecurityOptions = {},
): Promise<URL> {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw endpointError('URL must not be empty');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (error) {
    throw endpointError(`invalid URL (${error instanceof Error ? error.message : String(error)})`);
  }

  if (!parsed.hostname) {
    throw endpointError('URL must include a host');
  }
  if (parsed.username || parsed.password) {
    throw endpointError('embedded credentials are not allowed');
  }
  if (parsed.protocol !== 'https:' && !(options.allowLocalDevelopment && parsed.protocol === 'http:')) {
    throw endpointError('production endpoints must use HTTPS');
  }

  const host = normalizeHostname(parsed.hostname);
  if (CLOUD_METADATA_HOSTS.has(host)) {
    throw endpointError(`cloud metadata host ${parsed.hostname} is not allowed`);
  }
  if (!options.allowLocalDevelopment && isBlockedHostname(host)) {
    throw endpointError(`local host ${parsed.hostname} is not allowed`);
  }

  const literal = stripIpv6Brackets(parsed.hostname);
  if (isIP(literal)) {
    if (isCloudMetadataAddress(literal)) {
      throw endpointError(`cloud metadata address ${literal} is not allowed`);
    }
    if (!options.allowLocalDevelopment && isPrivateOrLocalAddress(literal)) {
      throw endpointError(`private, loopback, link-local, or unspecified address ${literal} is not allowed`);
    }
    return parsed;
  }

  const lookup = options.lookup ?? defaultLookup;
  let addresses: Array<{ address: string }>;
  try {
    addresses = await lookup(host);
  } catch (error) {
    throw endpointError(`DNS resolution failed for ${host} (${error instanceof Error ? error.message : String(error)})`);
  }
  if (addresses.length === 0) {
    throw endpointError(`DNS resolution returned no addresses for ${host}`);
  }
  for (const { address } of addresses) {
    if (isCloudMetadataAddress(address)) {
      throw endpointError(`host ${host} resolves to cloud metadata address ${address}`);
    }
    if (!options.allowLocalDevelopment && isPrivateOrLocalAddress(address)) {
      throw endpointError(`host ${host} resolves to private, loopback, link-local, or unspecified address ${address}`);
    }
  }

  return parsed;
}

function repeatedlyDecode(value: string): string {
  let current = value;
  for (let i = 0; i < 4; i += 1) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) {
        return decoded;
      }
      current = decoded;
    } catch {
      return current;
    }
  }
  return current;
}

export function validateEndpointPath(raw: string, settingName: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw endpointError(`${settingName} must not be empty`);
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed) || trimmed.startsWith('//')) {
    throw endpointError(`${settingName} must be a same-endpoint path, not an absolute URL`);
  }
  const decoded = repeatedlyDecode(trimmed);
  if (decoded.includes('\0') || decoded.includes('?') || decoded.includes('#') || decoded.includes('\\')) {
    throw endpointError(`${settingName} must not contain query, fragment, NUL, or backslash characters`);
  }
  const segments = decoded.split('/').filter((segment) => segment.length > 0);
  if (segments.some((segment) => segment === '..' || segment === '.')) {
    throw endpointError(`${settingName} must not contain path traversal segments`);
  }
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function endpointPrefix(base: URL): string {
  return base.pathname.replace(/\/+$/, '');
}

export function assertSameEndpointTarget(expectedBase: URL | string, requestUrl: URL | string): void {
  const expected = typeof expectedBase === 'string' ? new URL(expectedBase) : expectedBase;
  const request = typeof requestUrl === 'string' ? new URL(requestUrl) : requestUrl;
  if (request.origin !== expected.origin) {
    throw endpointError('credentialed requests must stay on the configured endpoint origin');
  }
  const prefix = endpointPrefix(expected);
  if (prefix && request.pathname !== prefix && !request.pathname.startsWith(`${prefix}/`)) {
    throw endpointError('credentialed requests must stay under the configured endpoint prefix');
  }
}

export function resolveEndpointUrl(base: URL | string, path: string, settingName: string): string {
  const parsedBase = typeof base === 'string' ? new URL(base) : new URL(base.toString());
  const safePath = validateEndpointPath(path, settingName);
  const prefix = endpointPrefix(parsedBase);
  parsedBase.pathname = `${prefix}${safePath}`;
  parsedBase.search = '';
  parsedBase.hash = '';
  assertSameEndpointTarget(typeof base === 'string' ? new URL(base) : base, parsedBase);
  return parsedBase.toString();
}

export function createTimeoutSignal(options: TimeoutOptions): AbortSignal {
  const controller = new AbortController();
  let settled = false;
  const finish = () => {
    settled = true;
    clearTimeout(timeout);
    options.signal?.removeEventListener('abort', onAbort);
  };
  const timeout = setTimeout(() => {
    if (!settled) {
      controller.abort(new Error(`Request timed out after ${options.timeoutMs}ms`));
    }
  }, options.timeoutMs);
  const onAbort = () => {
    if (!settled) {
      controller.abort(options.signal?.reason);
      finish();
    }
  };
  if (options.signal?.aborted) {
    controller.abort(options.signal.reason);
    finish();
  } else {
    options.signal?.addEventListener('abort', onAbort, { once: true });
    controller.signal.addEventListener('abort', finish, { once: true });
  }
  return controller.signal;
}

export async function secureFetch(
  input: string,
  init: RequestInit,
  timeoutMs: number,
  signal?: AbortSignal,
  securityOptions: EndpointSecurityOptions = {},
): Promise<Response> {
  // Always validated, immediately before the request: HTTPS only, no embedded credentials, no
  // cloud metadata, private, loopback or link-local address (by name or by what the name
  // resolves to). A caller cannot skip this by leaving the options out.
  await validateEndpointBase(input, securityOptions);

  const controller = new AbortController();
  const timeout = setTimeout(() => {
    controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  const onAbort = () => controller.abort(signal?.reason);
  try {
    if (signal?.aborted) {
      controller.abort(signal.reason);
    } else {
      signal?.addEventListener('abort', onAbort, { once: true });
    }
    // nosemgrep -- `input` passed validateEndpointBase above and redirects are not followed.
    return await fetch(input, {
      ...init,
      redirect: 'manual',
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener('abort', onAbort);
  }
}
