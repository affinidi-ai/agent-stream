import { useEffect, useState } from 'react';
import { apiClient } from '../api';

/** The DID methods a connection point or pairing can be created with. */
export type DidMethod = 'web' | 'webvh' | 'peer';

/** Where this gateway's DIDs live, as `GET /connection-points/did-methods` returns it. */
export interface DidMethodSupport {
  did_host: string;
  /** Loopback, or a private, link-local, CGNAT or `*.local` domain. */
  did_host_is_local: boolean;
  /** `localhost`, `*.localhost`, `127/8`, `::1` or the unspecified `0.0.0.0` and `::`: only a mediator on the same machine can reach it. */
  did_host_is_loopback: boolean;
  /**
   * `localhost` or a `*.localhost` name: the gateway serves its DIDs there over plain HTTP,
   * and a did:web is always fetched over HTTPS, so did:web can't work with any mediator.
   */
  did_web_unresolvable?: boolean;
  /** The method the gateway recommends: `peer` for a local DID host, else `web`. */
  recommended: 'peer' | 'web';
}

function asDidMethodSupport(value: unknown): DidMethodSupport | null {
  if (!value || typeof value !== 'object') return null;
  const data = value as Record<string, unknown>;
  if (
    typeof data.did_host !== 'string' ||
    typeof data.did_host_is_local !== 'boolean' ||
    typeof data.did_host_is_loopback !== 'boolean'
  ) {
    return null;
  }
  return {
    did_host: data.did_host,
    did_host_is_local: data.did_host_is_local,
    did_host_is_loopback: data.did_host_is_loopback,
    did_web_unresolvable: data.did_web_unresolvable === true,
    recommended: data.recommended === 'peer' ? 'peer' : 'web',
  };
}

/** Where the gateway wizards read their DID method support. */
export const CONNECTION_POINT_DID_METHODS = '/connection-points/did-methods';
/** How long a wizard waits for the answer before it falls back to Web. */
export const DID_METHODS_TIMEOUT_MS = 10_000;

/** What a wizard knows about its DID methods. */
export interface DidMethodSupportState {
  /** Where this gateway's DIDs live; `null` while loading, or when the gateway can't say. */
  support: DidMethodSupport | null;
  /**
   * The request hasn't answered yet. The step then commits no default and can't move on,
   * so a fast Next never saves Web before the recommendation arrives.
   */
  loading: boolean;
}

/**
 * Loads where this gateway's DIDs live, once per mount. When the gateway
 * can't say (no access, a timeout or another shape), `support` stays
 * `null` and `loading` turns false: the wizards then start on Web, as before.
 */
export function useDidMethodSupport(): DidMethodSupportState {
  const [state, setState] = useState<DidMethodSupportState>({ support: null, loading: true });
  useEffect(() => {
    let current = true;
    setState({ support: null, loading: true });
    const load = async () => {
      let support: DidMethodSupport | null = null;
      try {
        const response = await apiClient.get(CONNECTION_POINT_DID_METHODS, {
          timeout: DID_METHODS_TIMEOUT_MS,
        });
        support = asDidMethodSupport(response?.data);
      } catch {
        support = null;
      }
      if (current) setState({ support, loading: false });
    };
    load();
    return () => {
      current = false;
    };
  }, []);
  return state;
}

/** The method a wizard starts with: the one the gateway recommends, else Web. */
export function defaultDidMethod(support: DidMethodSupport | null): DidMethod {
  return support?.recommended ?? 'web';
}

/** Whether a mediator must fetch the DID document from this gateway's host. */
export function needsReachableDidHost(method: string): boolean {
  return method === 'web' || method === 'webvh';
}

/**
 * Whether did:web and did:webvh can't work: this gateway's DIDs live on a loopback host
 * and the mediator is known to be on another machine, hosted or on the same private
 * network, neither of which can reach this machine's loopback. `mediatorIsLoopback` is
 * `undefined` when the mediator isn't known yet. A private (not loopback) host is never
 * blocked: a mediator on the same network might reach it.
 */
export function webDidsBlocked(
  support: DidMethodSupport | null,
  mediatorIsLoopback: boolean | undefined
): boolean {
  return Boolean(support?.did_host_is_loopback) && mediatorIsLoopback === false;
}

/** Whether did:web can't work with any mediator: this gateway's DIDs live on a `localhost` name. */
export function webDidBlocked(support: DidMethodSupport | null): boolean {
  return Boolean(support?.did_web_unresolvable);
}

/** Whether `method` can't work here, so its option is disabled. */
export function didMethodBlocked(
  method: string,
  support: DidMethodSupport | null,
  mediatorIsLoopback: boolean | undefined
): boolean {
  return (
    (webDidsBlocked(support, mediatorIsLoopback) && needsReachableDidHost(method)) ||
    (method === 'web' && webDidBlocked(support))
  );
}

/** The host (with any port) of `url`, such as an invitation link; `undefined` when it has none. */
export function mediatorHostOf(url: string): string | undefined {
  try {
    return new URL(url.trim()).host || undefined;
  } catch {
    return undefined;
  }
}

/** The 16-bit groups of an IPv6 address as the URL parser serialises it, else `null`. */
function ipv6Groups(address: string): number[] | null {
  const halves = address.split('::');
  if (halves.length > 2) return null;
  const parse = (part: string) => (part === '' ? [] : part.split(':').map(g => parseInt(g, 16)));
  const head = parse(halves[0]);
  const tail = halves.length === 2 ? parse(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 1 && fill !== 0) || fill < 0) return null;
  const groups = [...head, ...new Array<number>(fill).fill(0), ...tail];
  return groups.some(g => Number.isNaN(g)) ? null : groups;
}

/** The IPv4 octets an IPv6 address is delivered to: its mapped, compatible and NAT64 forms. */
function embeddedIpv4(groups: number[]): number[] | null {
  const octets = [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff];
  const zeros = groups.slice(0, 5).every(g => g === 0);
  const loopbackOrUnspecified = groups.slice(0, 7).every(g => g === 0) && groups[7] <= 1;
  if (zeros && groups[5] === 0xffff) return octets;
  if (groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every(g => g === 0)) {
    return octets;
  }
  if (zeros && groups[5] === 0 && !loopbackOrUnspecified) return octets;
  return null;
}

function isLocalIpv4([a, b, c, d]: number[]): boolean {
  return (
    (a === 0 && b === 0 && c === 0 && d === 0) || // unspecified, 0.0.0.0 only
    a === 127 || // loopback
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  );
}

function isLoopbackIpv4([a, b, c, d]: number[]): boolean {
  return (a === 0 && b === 0 && c === 0 && d === 0) || a === 127;
}

function isLoopbackIpv6(groups: number[]): boolean {
  const loopback = groups.slice(0, 7).every(g => g === 0) && groups[7] === 1;
  const unspecified = groups.every(g => g === 0);
  if (loopback || unspecified) return true;
  const embedded = embeddedIpv4(groups);
  return embedded !== null && isLoopbackIpv4(embedded);
}

function isLocalIpv6(groups: number[]): boolean {
  const loopback = groups.slice(0, 7).every(g => g === 0) && groups[7] === 1;
  const unspecified = groups.every(g => g === 0);
  if (loopback || unspecified) return true;
  if ((groups[0] & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((groups[0] & 0xfe00) === 0xfc00) return true; // unique-local fc00::/7
  const embedded = embeddedIpv4(groups);
  return embedded !== null && isLocalIpv4(embedded);
}

/**
 * Whether the host of `url`, such as an invitation link served by the inviter's mediator,
 * is only reachable from this machine or its private network. Decided from the host name
 * alone, with no DNS, by the same tiers as the backend's `is_local_url`: `localhost`,
 * `*.localhost`, loopback and unspecified addresses, RFC 1918, link-local (`169.254/16`,
 * `fe80::/10`) and unique-local (`fc00::/7`) addresses, and the IPv4 forms an IPv6
 * address can carry. Like the backend, a mediator on a shared address space
 * (`100.64/10`) or a `*.local` name counts as hosted. `undefined` when `url` has no host.
 */
export function isLocalMediatorUrl(url: string): boolean | undefined {
  return classifyMediatorHost(url, isLocalIpv4, isLocalIpv6);
}

/**
 * Whether the host of `url` is on this machine only: `localhost`, `*.localhost`, or a
 * loopback or unspecified address, also in the IPv4 forms an IPv6 address can carry.
 * Mirrors the backend's `is_loopback_url`. Only such a mediator can fetch a DID served on
 * a loopback host: one on the private network can't reach this machine's loopback.
 * `undefined` when `url` has no host.
 */
export function isLoopbackMediatorUrl(url: string): boolean | undefined {
  return classifyMediatorHost(url, isLoopbackIpv4, isLoopbackIpv6);
}

function classifyMediatorHost(
  url: string,
  ipv4: (octets: number[]) => boolean,
  ipv6: (groups: number[]) => boolean
): boolean | undefined {
  let hostname: string;
  try {
    hostname = new URL(url.trim()).hostname.toLowerCase();
  } catch {
    return undefined;
  }
  if (!hostname) return undefined;
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    const groups = ipv6Groups(hostname.slice(1, -1));
    return groups ? ipv6(groups) : undefined;
  }
  const name = hostname.endsWith('.') ? hostname.slice(0, -1) : hostname;
  if (name === 'localhost' || name.endsWith('.localhost')) return true;
  const parts = name.split('.');
  if (parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p))) {
    return ipv4(parts.map(Number));
  }
  return false;
}

/** Why did:web can't work from a `localhost` DID host, whatever the mediator. */
export function webDidReason(didHost: string): string {
  return `This gateway serves its DIDs on ${didHost} over plain HTTP, but a did:web is always fetched over HTTPS, so no mediator can resolve it. Use did:peer or did:webvh.`;
}

/** Why did:web and did:webvh can't work from a loopback DID host. */
export function loopbackDidHostReason(didHost: string): string {
  return `This gateway runs on ${didHost}, so a mediator on another machine can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain.`;
}

/** Why did:web and did:webvh likely won't work from a private DID host. */
export function privateDidHostReason(didHost: string): string {
  return `This gateway's DIDs are on ${didHost}, a local-network address a hosted mediator usually can't reach. Use did:peer unless the mediator is on the same network.`;
}

/** The reason that matches where this gateway's DIDs live: certain for loopback, else soft. */
export function didHostReason(support: DidMethodSupport): string {
  return support.did_host_is_loopback
    ? loopbackDidHostReason(support.did_host)
    : privateDidHostReason(support.did_host);
}

/**
 * The method a wizard step shows and submits: the one the user picked (or a resumed
 * wizard state), else the default; Peer when the picked one can't work (the option is
 * then disabled and the field shows why, so the switch is never silent). Empty while
 * the support is `loading` and nothing was picked: no default is committed yet.
 */
export function effectiveDidMethod(
  picked: string,
  support: DidMethodSupport | null,
  mediatorIsLoopback: boolean | undefined,
  loading = false
): string {
  if (!picked && loading) return '';
  const chosen = picked || defaultDidMethod(support);
  return didMethodBlocked(chosen, support, mediatorIsLoopback) ? 'peer' : chosen;
}
