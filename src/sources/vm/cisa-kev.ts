/**
 * ESIT VM Adapter: CISA Known Exploited Vulnerabilities (KEV)
 *
 * Signal source: confirms active exploitation, provides remediation due dates.
 * Method: HTTP fetch (single JSON file)
 * Auth: None
 * Layer: Signal
 */

import { CveRecord } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('cisa-kev');

interface KevCatalogue {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: KevEntry[];
}

interface KevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  notes: string;
}

export class CisaKevAdapter extends BaseVmAdapter {
  readonly id = 'cisa_kev';
  readonly name = 'CISA KEV';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      const catalogue = await httpFetch<KevCatalogue>({ url: this.config.url, timeout: 30_000 });
      log.info(`CISA KEV catalogue: ${catalogue.count} entries (version ${catalogue.catalogVersion})`);

      const records: Partial<CveRecord>[] = [];
      for (const entry of catalogue.vulnerabilities) {
        const normalized = this.normalize(entry, fetchedAt);
        if (normalized) records.push(normalized);
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`CISA KEV fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(entry: KevEntry, fetchedAt: string): Partial<CveRecord> | null {
    if (!entry.cveID) return null;
    const cveId = entry.cveID.toUpperCase();

    return {
      id: cveId,
      canonical_key: cveId,
      title: entry.vulnerabilityName || undefined,
      description: entry.shortDescription || undefined,
      known_exploited: true,
      kev_sources: ['CISA'],
      kev_due_date: entry.dueDate || undefined,
      kev_date_added: entry.dateAdded || undefined,
      affected_products: [{
        vendor: entry.vendorProject,
        product: entry.product,
        source: this.id,
      }],
      sources: [this.makeProvenance(fetchedAt)],
    };
  }
}
