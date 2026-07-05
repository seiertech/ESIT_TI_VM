/**
 * ESIT NDJSON Emitter
 *
 * Writes records as newline-delimited JSON for streaming consumption.
 * Produces: full dumps and delta files.
 */

import { writeFileSync, appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { CveRecord } from '../../schema/cve.schema.js';
import { IocRecord } from '../../schema/ioc.schema.js';
import { DeltaRecord } from '../../schema/delta.schema.js';
import { createLogger } from '../common/logger.js';

const log = createLogger('emit-ndjson');

/**
 * Write an array of records as NDJSON to a file.
 */
export function writeNdjson<T>(path: string, records: T[]): void {
  ensureDir(path);
  const lines = records.map((r) => JSON.stringify(r)).join('\n');
  writeFileSync(path, lines + (records.length > 0 ? '\n' : ''), 'utf-8');
  log.info(`Wrote ${records.length} records to ${path}`);
}

/**
 * Write the full VM output (all current CVE records).
 */
export function emitVulnsFull(path: string, records: Map<string, CveRecord>): void {
  writeNdjson(path, Array.from(records.values()));
}

/**
 * Write the full TI output (all current IOC records).
 */
export function emitIocsFull(path: string, records: Map<string, IocRecord>): void {
  writeNdjson(path, Array.from(records.values()));
}

/**
 * Write the delta output (changes since last run).
 */
export function emitDelta(path: string, deltas: DeltaRecord[]): void {
  // Filter out UNCHANGED (those don't appear in delta output)
  const meaningful = deltas.filter((d) => d.change_type !== 'UNCHANGED');
  writeNdjson(path, meaningful);
}

/**
 * Append a single record to an NDJSON file (for streaming writes).
 */
export function appendNdjson<T>(path: string, record: T): void {
  ensureDir(path);
  appendFileSync(path, JSON.stringify(record) + '\n', 'utf-8');
}

function ensureDir(filePath: string): void {
  const dir = dirname(filePath);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}
