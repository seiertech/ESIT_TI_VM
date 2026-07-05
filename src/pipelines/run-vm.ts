/**
 * ESIT VM Pipeline Orchestrator
 *
 * Entrypoint: `npm run vm`
 *
 * Executes the full VM pipeline:
 * 1. Load config → identify enabled sources
 * 2. Fetch → call each adapter in parallel (with isolation)
 * 3. Normalize → (handled inside adapters)
 * 4. Merge → combine by CVE-ID with precedence
 * 5. Diff → compare vs snapshot → classify changes
 * 6. Emit → write full + delta + jira-shaped artifacts
 * 7. Snapshot → persist new state + _meta/run.json
 */

import { resolve } from 'node:path';
import { loadSourcesConfig } from '../common/config.js';
import { generateRunId } from '../common/hash.js';
import { createLogger } from '../common/logger.js';
import { SourceHealth, RunMeta } from '../common/types.js';
import { createVmAdapters } from '../sources/vm/index.js';
import { mergeAllCveRecords } from '../merge/cve-merge.js';
import { detectChanges } from '../diff/change-detector.js';
import { loadSnapshot, saveSnapshot } from '../diff/snapshot.js';
import { emitVulnsFull, emitDelta } from '../emit/ndjson.js';
import { mapVmDeltasToJira, writeJiraImport } from '../emit/jira-mapper.js';
import { writeRunMeta } from './run-meta.js';
import { CveRecord } from '../../schema/cve.schema.js';

const log = createLogger('vm-pipeline');

const OUT_DIR = resolve(process.cwd(), 'out');
const VULNS_DIR = resolve(OUT_DIR, 'vulns');
const JIRA_DIR = resolve(OUT_DIR, 'jira');
const META_DIR = resolve(OUT_DIR, '_meta');

async function main(): Promise<void> {
  const runId = generateRunId('vm');
  const startedAt = new Date().toISOString();
  log.info(`=== VM Pipeline started === (run: ${runId})`);

  // 1. Load config
  const config = loadSourcesConfig();
  const adapters = createVmAdapters(config.vm_sources);
  log.info(`Enabled VM sources: ${adapters.map((a) => a.id).join(', ')}`);

  // 2. Fetch from all sources (with error isolation)
  const sourceHealths: SourceHealth[] = [];
  const allPartials = new Map<string, Partial<CveRecord>[]>();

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
        // Group partials by canonical key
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

  log.info(`Fetched ${allPartials.size} unique CVE keys from ${adapters.length} sources`);

  // 3. Merge by CVE-ID
  const merged = mergeAllCveRecords(allPartials);
  log.info(`Merged into ${merged.size} canonical CVE records`);

  // 4. Diff against previous snapshot
  const previousSnapshot = loadSnapshot<CveRecord>('vm');
  const diffResult = detectChanges(merged, previousSnapshot, 'vm', runId);
  log.info(`Diff: ${diffResult.summary.new} new, ${diffResult.summary.enriched} enriched, ${diffResult.summary.expired} expired, ${diffResult.summary.unchanged} unchanged`);

  // 5. Emit outputs
  emitVulnsFull(resolve(VULNS_DIR, 'vulns-full.ndjson'), merged);
  emitDelta(resolve(VULNS_DIR, 'delta-latest.json'), diffResult.deltas);

  // 6. Jira-shaped output
  const jiraRecords = mapVmDeltasToJira(diffResult.deltas);
  writeJiraImport(resolve(JIRA_DIR, 'vulns-import.json'), jiraRecords);

  // 7. Save snapshot
  saveSnapshot('vm', diffResult.newSnapshot);

  // 8. Write run metadata
  const completedAt = new Date().toISOString();
  const runMeta: RunMeta = {
    run_id: runId,
    pipeline: 'vm',
    started_at: startedAt,
    completed_at: completedAt,
    duration_ms: Date.now() - new Date(startedAt).getTime(),
    sources: sourceHealths,
    totals: diffResult.summary,
  };
  writeRunMeta(resolve(META_DIR, 'run-vm.json'), runMeta);

  log.info(`=== VM Pipeline complete === (${runMeta.duration_ms}ms)`);
  log.info(`Output: ${merged.size} total, ${jiraRecords.length} Jira records`);
}

// Execute
main().catch((err) => {
  log.error(`VM Pipeline fatal error: ${err.message}`);
  process.exit(1);
});
