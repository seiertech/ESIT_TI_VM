/**
 * ESIT Snapshot Manager
 *
 * Reads and writes pipeline state snapshots to disk.
 * Snapshots are committed to git and serve as the state for diff detection.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { CveRecord } from '../../schema/cve.schema.js';
import { IocRecord } from '../../schema/ioc.schema.js';
import { createLogger } from '../common/logger.js';
import { Snapshot } from './change-detector.js';

const log = createLogger('snapshot');

const DATA_DIR = resolve(process.cwd(), 'data');

interface SerializedSnapshot {
  pipeline: 'vm' | 'ti';
  timestamp: string;
  record_count: number;
  records: Record<string, unknown>;
  content_hashes: Record<string, string>;
}

/**
 * Load the previous snapshot for a pipeline.
 * Returns an empty snapshot if none exists.
 */
export function loadSnapshot<T extends CveRecord | IocRecord>(
  pipeline: 'vm' | 'ti'
): Snapshot<T> {
  const path = getSnapshotPath(pipeline);

  if (!existsSync(path)) {
    log.info(`No previous snapshot found for ${pipeline} pipeline (first run)`);
    return { records: new Map(), content_hashes: new Map() };
  }

  try {
    const raw = readFileSync(path, 'utf-8');
    const data: SerializedSnapshot = JSON.parse(raw);

    const records = new Map<string, T>();
    const content_hashes = new Map<string, string>();

    for (const [key, record] of Object.entries(data.records)) {
      records.set(key, record as T);
    }
    for (const [key, hash] of Object.entries(data.content_hashes)) {
      content_hashes.set(key, hash);
    }

    log.info(`Loaded snapshot for ${pipeline}: ${records.size} records`);
    return { records, content_hashes };
  } catch (err) {
    log.warn(`Failed to load snapshot for ${pipeline}, starting fresh`, {
      error: (err as Error).message,
    });
    return { records: new Map(), content_hashes: new Map() };
  }
}

/**
 * Save the current snapshot for a pipeline.
 */
export function saveSnapshot<T extends CveRecord | IocRecord>(
  pipeline: 'vm' | 'ti',
  snapshot: Snapshot<T>
): void {
  if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

  const path = getSnapshotPath(pipeline);
  const data: SerializedSnapshot = {
    pipeline,
    timestamp: new Date().toISOString(),
    record_count: snapshot.records.size,
    records: Object.fromEntries(snapshot.records),
    content_hashes: Object.fromEntries(snapshot.content_hashes),
  };

  writeFileSync(path, JSON.stringify(data), 'utf-8');
  log.info(`Saved snapshot for ${pipeline}: ${snapshot.records.size} records`);
}

/**
 * Get the file path for a pipeline's snapshot.
 */
function getSnapshotPath(pipeline: 'vm' | 'ti'): string {
  return resolve(DATA_DIR, `snapshot-${pipeline}.json`);
}
