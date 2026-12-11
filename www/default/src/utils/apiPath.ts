/**
 * Whether an API path reaches only the endpoint it was written for. The
 * browser resolves a `.` or `..` segment before sending a request, including
 * one that is percent-encoded or split by a backslash. React Router turns
 * `%2F` in a route parameter back into `/`, so an id taken from the page
 * address could otherwise aim a dashboard call at another endpoint.
 */
export function isConfinedApiPath(path: string): boolean {
  const [pathname] = path.split(/[?#]/, 1);
  return !pathname.split(/[\\/]/).some(segment => {
    const dots = segment.replace(/%2e/gi, '.');
    return dots === '.' || dots === '..';
  });
}

/** A Surface's API path, `/api/v1/pipes/<id>` and then `suffix`, with the id encoded. */
export function pipeApiPath(pipeId: string, suffix = ''): string {
  return `/api/v1/pipes/${encodeURIComponent(pipeId)}${suffix}`;
}
