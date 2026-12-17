import { randomUUID } from 'node:crypto';

/** The id the surface gave the call when it is usable text, otherwise a fresh one. Always text. */
export function resolveToolCallId(providerId: unknown): string {
  return typeof providerId === 'string' && providerId.length > 0 ? providerId : `call_${randomUUID()}`;
}
