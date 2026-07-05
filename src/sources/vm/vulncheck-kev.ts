/**
 * ESIT VM Adapter: VulnCheck KEV
 *
 * Extended known-exploitation evidence beyond CISA KEV.
 * Method: HTTP API
 * Auth: Required (free community token)
 * Layer: Signal
 */

import { CveRecord } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('vulncheck-kev');

interface VulnCheckKevEntry {
  cve: string[];
  vendor: string;
  product: string;
  description: string;
  date_added: string;
  due_date?: string;
  exploitation_status?: string;
  references?: string[];
}

interface VulnCheckResponse {
  data: VulnCheckKevEntry[];
  meta?: { total_documents: number };
}

export class VulnCheckKevAdapter extends BaseVmAdapter {
  readonly id = 'vulncheck_kev';
  readonly name = 'VulnCheck KEV';

  private readonly apiToken: string | undefined;

  constructor(config: SourceConfig) {
    super(config);
    this.apiToken = config.auth_env ? process.env[config.auth_env] : undefined;
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    if (!this.apiToken) {
      log.warn('VulnCheck KEV: No API token, skipping');
      return { source: this.id, success: false, data: [], error: 'No VULNCHECK_API_TOKEN', fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }

    try {
      const response = await httpFetch<VulnCheckResponse>({
        url: this.config.url,
        headers: { 'Authorization': `Bearer ${this.apiToken}` },
        timeout: 60_000,
      });

      log.info(`VulnCheck KEV: ${response.data.length} entries`);

      const records: Partial<CveRecord>[] = [];
      for (const entry of response.data) {
        const normalized = this.normalize(entry, fetchedAt);
        records.push(...normalized);
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`VulnCheck KEV fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(entry: VulnCheckKevEntry, fetchedAt: string): Partial<CveRecord>[] {
    const records: Partial<CveRecord>[] = [];

    for (const cve of entry.cve) {
      const cveId = cve.toUpperCase();
      records.push({
        id: cveId,
        canonical_key: cveId,
        known_exploited: true,
        kev_sources: ['VulnCheck'],
        kev_date_added: entry.date_added || undefined,
        kev_due_date: entry.due_date || undefined,
        affected_products: [{
          vendor: entry.vendor,
          product: entry.product,
          source: this.id,
        }],
        references: entry.references?.map((url) => ({ url, source: this.id })),
        sources: [this.makeProvenance(fetchedAt)],
      });
    }

    return records;
  }
}
