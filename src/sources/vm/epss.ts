/**
 * ESIT VM Adapter: EPSS (Exploit Prediction Scoring System)
 *
 * Probabilistic exploitation likelihood from FIRST.
 * Method: HTTP fetch (gzipped CSV)
 * Auth: None
 * Layer: Signal
 */

import { gunzipSync } from 'node:zlib';
import { CveRecord } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetchBuffer } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('epss');

export class EpssAdapter extends BaseVmAdapter {
  readonly id = 'epss';
  readonly name = 'EPSS (FIRST)';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      const buffer = await httpFetchBuffer({ url: this.config.url, timeout: 60_000 });
      const decompressed = gunzipSync(buffer).toString('utf-8');
      const lines = decompressed.split('\n');

      // Skip comment lines and header
      const dataLines = lines.filter((l) => !l.startsWith('#') && l.includes(','));
      const header = dataLines.shift(); // Remove CSV header row
      if (!header) throw new Error('Empty EPSS CSV');

      // Determine date from header comment
      const dateComment = lines.find((l) => l.startsWith('#'));
      const dateMatch = dateComment?.match(/(\d{4}-\d{2}-\d{2})/);
      const scoreDate = dateMatch?.[1] || new Date().toISOString().split('T')[0]!;

      log.info(`EPSS: Processing ${dataLines.length} scores (date: ${scoreDate})`);

      const records: Partial<CveRecord>[] = [];
      for (const line of dataLines) {
        const [cve, scoreStr, percentileStr] = line.split(',');
        if (!cve || !scoreStr) continue;

        const cveId = cve.trim().toUpperCase();
        if (!cveId.startsWith('CVE-')) continue;

        const score = parseFloat(scoreStr);
        const percentile = parseFloat(percentileStr || '0');

        if (isNaN(score)) continue;

        records.push({
          id: cveId,
          canonical_key: cveId,
          epss: { score, percentile, date: scoreDate },
          sources: [this.makeProvenance(fetchedAt)],
        });
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`EPSS fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }
}
