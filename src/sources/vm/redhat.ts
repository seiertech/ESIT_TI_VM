/**
 * ESIT VM Adapter: Red Hat Security Data
 *
 * Red Hat severity, fix status, and affected packages.
 * Method: HTTP API (paginated)
 * Auth: None
 * Layer: Enrichment
 */

import { CveRecord, scoreToBand } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('redhat');

interface RedHatCve {
  CVE: string;
  severity: string;
  public_date: string;
  advisories: string[];
  bugzilla: string;
  bugzilla_description: string;
  cvss_score: number;
  cvss_scoring_vector: string;
  cvss3_score?: number;
  cvss3_scoring_vector?: string;
  CWE: string;
  affected_packages: string[];
  resource_url: string;
}

export class RedHatAdapter extends BaseVmAdapter {
  readonly id = 'redhat_security';
  readonly name = 'Red Hat Security Data';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();
    const records: Partial<CveRecord>[] = [];

    try {
      // Fetch recently modified CVEs (last 7 days)
      const after = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString().split('T')[0] as string;
      let page = 1;
      const perPage = 100;
      let hasMore = true;

      while (hasMore) {
        const data = await httpFetch<RedHatCve[]>({
          url: this.config.url,
          params: { after, page, per_page: perPage },
          timeout: 30_000,
        });

        log.info(`Red Hat page ${page}: ${data.length} records`);

        for (const item of data) {
          const normalized = this.normalize(item, fetchedAt);
          if (normalized) records.push(normalized);
        }

        hasMore = data.length === perPage;
        page++;
        await new Promise((r) => setTimeout(r, 1000));
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`Red Hat fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(item: RedHatCve, fetchedAt: string): Partial<CveRecord> | null {
    if (!item.CVE) return null;
    const cveId = item.CVE.toUpperCase();

    const cvssEntries: NonNullable<CveRecord['cvss']> = [];
    if (item.cvss3_score && item.cvss3_scoring_vector) {
      cvssEntries.push({ version: '3.1', vector: item.cvss3_scoring_vector, score: item.cvss3_score, source: this.id });
    }
    if (item.cvss_score && item.cvss_scoring_vector) {
      cvssEntries.push({ version: '2.0', vector: item.cvss_scoring_vector, score: item.cvss_score, source: this.id });
    }

    const cwes: NonNullable<CveRecord['cwe']> = [];
    if (item.CWE && item.CWE !== 'unknown') {
      const cweIds = item.CWE.split('->').map((c) => c.trim()).filter((c) => c.startsWith('CWE-'));
      for (const id of cweIds) cwes.push({ id, source: this.id });
    }

    const affected: NonNullable<CveRecord['affected_products']> = [];
    if (item.affected_packages) {
      for (const pkg of item.affected_packages) {
        affected.push({ product: pkg, vendor: 'Red Hat', source: this.id });
      }
    }

    const references: NonNullable<CveRecord['references']> = [];
    if (item.resource_url) references.push({ url: item.resource_url, tags: ['vendor-advisory'], source: this.id });
    if (item.bugzilla) references.push({ url: item.bugzilla, tags: ['issue-tracking'], source: this.id });

    const primaryCvss = cvssEntries.length > 0 ? cvssEntries[0] : undefined;

    return {
      id: cveId,
      canonical_key: cveId,
      title: item.bugzilla_description || undefined,
      cvss: cvssEntries.length > 0 ? cvssEntries : undefined,
      cvss_primary: primaryCvss,
      severity: scoreToBand(primaryCvss?.score),
      cwe: cwes.length > 0 ? cwes : undefined,
      affected_products: affected.length > 0 ? affected : undefined,
      references: references.length > 0 ? references : undefined,
      sources: [this.makeProvenance(fetchedAt)],
      date_published: item.public_date,
    };
  }
}
