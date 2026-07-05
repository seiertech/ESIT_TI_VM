/**
 * ESIT Content Hashing
 * Deterministic content hashing for idempotency checks.
 */

import { createHash } from 'node:crypto';

/**
 * Compute a deterministic SHA-256 content hash from canonical fields.
 * Sorts object keys to ensure deterministic output regardless of insertion order.
 */
export function computeContentHash(obj: Record<string, unknown>): string {
  const canonical = deterministicStringify(obj);
  return createHash('sha256').update(canonical).digest('hex');
}

/**
 * Deterministic JSON serialization (sorted keys, no undefined values).
 */
function deterministicStringify(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    return '[' + value.map(deterministicStringify).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    const pairs = keys
      .filter((k) => (value as Record<string, unknown>)[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${deterministicStringify((value as Record<string, unknown>)[k])}`);
    return '{' + pairs.join(',') + '}';
  }
  return String(value);
}

/**
 * Generate a run ID (timestamp + random suffix).
 */
export function generateRunId(pipeline: 'vm' | 'ti'): string {
  const timestamp = new Date().toISOString().replace(/[-:T.]/g, '').slice(0, 14);
  const random = Math.random().toString(36).slice(2, 8);
  return `${pipeline}-${timestamp}-${random}`;
}
