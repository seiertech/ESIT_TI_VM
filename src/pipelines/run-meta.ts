/**
 * ESIT Run Metadata Writer
 *
 * Writes _meta/run.json files that provide pipeline health
 * and per-source status/counts/timestamps.
 */

import { writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { RunMeta } from '../common/types.js';
import { createLogger } from '../common/logger.js';

const log = createLogger('run-meta');

/**
 * Write pipeline run metadata to the specified path.
 */
export function writeRunMeta(path: string, meta: RunMeta): void {
  const dir = dirname(path);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

  const output = {
    ...meta,
    health: computeHealth(meta),
    summary_line: buildSummaryLine(meta),
  };

  writeFileSync(path, JSON.stringify(output, null, 2), 'utf-8');
  log.info(`Run metadata written to ${path}`);
}

/**
 * Compute overall pipeline health from source statuses.
 */
function computeHealth(meta: RunMeta): 'healthy' | 'degraded' | 'critical' {
  const total = meta.sources.length;
  const failed = meta.sources.filter((s) => s.status === 'failed').length;
  const skipped = meta.sources.filter((s) => s.status === 'skipped').length;

  if (failed === 0 && skipped === 0) return 'healthy';
  if (failed > total / 2) return 'critical';
  return 'degraded';
}

/**
 * Build a human-readable summary line.
 */
function buildSummaryLine(meta: RunMeta): string {
  const okCount = meta.sources.filter((s) => s.status === 'ok').length;
  const totalSources = meta.sources.length;
  const { new: n, enriched, expired, total } = meta.totals;

  return `${meta.pipeline.toUpperCase()} pipeline: ${okCount}/${totalSources} sources OK | ${total} records (${n} new, ${enriched} enriched, ${expired} expired) | ${meta.duration_ms}ms`;
}
