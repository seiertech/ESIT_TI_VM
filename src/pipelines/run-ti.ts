/**
 * ESIT TI Pipeline Orchestrator
 *
 * Entrypoint: `npm run ti`
 *
 * Executes the full TI pipeline:
 * 1. Load config → identify enabled sources
 * 2. Fetch → call each adapter (with isolation)
 * 3. Normalize → (handled inside adapters)
 * 4. Merge → combine by type:value with source-weighted confidence
 * 5. Diff → compare vs snapshot → classify changes
 * 6. Emit → write full + delta + jira-shaped + blocklists
 * 7. Snapshot → persist new state + _meta/run.json
 */

import { resolve } from 'node:path';
import { loadSourcesConfig } from '../common/config.js';
import { generateRunId } from '../common/hash.js';
import { createLogger } from '../common/logger.js';
import { SourceHealth, RunMeta } from '../common/types.js';
import { createTiAdapters } from '../sources/ti/index.js';
import { mergeAllIocRecords } from '../merge/ioc-merge.js';
import { detectChanges } from '../diff/change-detector.js';
import { loadSnapshot, saveSnapshot } from '../diff/snapshot.js';
import { emitIocsFull, emitDelta } from '../emit/ndjson.js';
import { mapTiDeltasToJira, writeJiraImport } from '../emit/jira-mapper.js';
import { emitBlocklists } from '../emit/blocklist.js';
import { writeRunMeta } from './run-meta.js';
import { IocRecord } from '../../schema/ioc.schema.js';

const log = createLogger('ti-pipeline');

const OUT_DIR = resolve(process.cwd(), 'out');
const IOCS_DIR = resolve(OUT_DIR, 'iocs');
const JIRA_DIR = resolve(OUT_DIR, 'jira');
const META_DIR = resolve(OUT_DIR, '_meta');
const BLOCKLIST_DIR = resolve(OUT_DIR, 'blocklists');

async function main(): Promise<void> {
  const runId = generateRunId('ti');
  const startedAt = new Date().toISOString();
  log.info(`=== TI Pipeline started === (run: ${runId})`);

  // 1. Load config
  const config = loadSourcesConfig();
  const adapters = createTiAdapters(config.ti_sources);
  log.info(`Enabled TI sources: ${adapters.map((a) => a.id).join(', ')}`);

  // 2. Fetch from all sources (with error isolation)
  const sourceHealths: SourceHealth[] = [];
  const allPartials = new Map<string, Partial<IocRecord>[]>();

  for (const adapter of adapters) {
    log.info(`Fetching from ${adapter.name}...`);
    try {
      const result = await adapter.fetch();

      sourceHealths.push({
        source: adapter.id,
        status: result.success ? 'ok' : 'failed',
        record_count: result.record_count,
        fetched_at: result.fetched_at,
        duration_ms: result.duration_ms,
        error: result.error,
      });

      if (result.success) {
        for (const record of result.data) {
          const key = record.canonical_key;
          if (!key) continue;
          const existing = allPartials.get(key) || [];
          existing.push(record);
          allPartials.set(key, existing);
        }
        log.info(`  ✓ ${adapter.name}: ${result.record_count} records (${result.duration_ms}ms)`);
      } else {
        log.warn(`  ✗ ${adapter.name}: ${result.error}`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      log.error(`  ✗ ${adapter.name} threw: ${msg}`);
      sourceHealths.push({
        source: adapter.id,
        status: 'failed',
        record_count: 0,
        fetched_at: new Date().toISOString(),
        duration_ms: 0,
        error: msg,
      });
    }
  }

  log.info(`Fetched ${allPartials.size} unique IOC keys from ${adapters.length} sources`);

  // 3. Merge by type:value
  const merged = mergeAllIocRecords(allPartials);
  log.info(`Merged into ${merged.size} canonical IOC records`);

  // 4. Diff against previous snapshot
  const previousSnapshot = loadSnapshot<IocRecord>('ti');
  const diffResult = detectChanges(merged, previousSnapshot, 'ti', runId);
  log.info(`Diff: ${diffResult.summary.new} new, ${diffResult.summary.enriched} enriched, ${diffResult.summary.expired} expired, ${diffResult.summary.unchanged} unchanged`);

  // 5. Emit outputs
  emitIocsFull(resolve(IOCS_DIR, 'iocs-full.ndjson'), merged);
  emitDelta(resolve(IOCS_DIR, 'delta-latest.json'), diffResult.deltas);

  // 6. Jira-shaped output
  const jiraRecords = mapTiDeltasToJira(diffResult.deltas);
  writeJiraImport(resolve(JIRA_DIR, 'iocs-import.json'), jiraRecords);

  // 7. Blocklists
  emitBlocklists(BLOCKLIST_DIR, merged, {
    minConfidence: 70,
    confirmedOnly: false,
    maxEntries: 10_000,
  });

  // 8. Save snapshot
  saveSnapshot('ti', diffResult.newSnapshot);

  // 9. Write run metadata
  const completedAt = new Date().toISOString();
  const runMeta: RunMeta = {
    run_id: runId,
    pipeline: 'ti',
    started_at: startedAt,
    completed_at: completedAt,
    duration_ms: Date.now() - new Date(startedAt).getTime(),
    sources: sourceHealths,
    totals: diffResult.summary,
  };
  writeRunMeta(resolve(META_DIR, 'run-ti.json'), runMeta);

  log.info(`=== TI Pipeline complete === (${runMeta.duration_ms}ms)`);
  log.info(`Output: ${merged.size} total IOCs, ${jiraRecords.length} Jira records`);
}

// Execute
main().catch((err) => {
  log.error(`TI Pipeline fatal error: ${err.message}`);
  process.exit(1);
});
