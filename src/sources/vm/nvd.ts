/**
 * ESIT VM Adapter: NVD (National Vulnerability Database)
 *
 * Enrichment source: CVSS scores, CPE, CWE from NVD API 2.0.
 * Method: HTTP API (paginated)
 * Auth: Optional key (higher rate limits)
 * Layer: Enrichment
 */

import { CveRecord, scoreToBand } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('nvd');

interface NvdCveItem {
  cve: {
    id: string;
    descriptions?: Array<{ lang: string; value: string }>;
    metrics?: {
      cvssMetricV40?: Array<{ cvssData: { vectorString: string; baseScore: number } }>;
      cvssMetricV31?: Array<{ cvssData: { vectorString: string; baseScore: number }; type: string }>;
      cvssMetricV30?: Array<{ cvssData: { vectorString: string; baseScore: number }; type: string }>;
      cvssMetricV2?: Array<{ cvssData: { vectorString: string; baseScore: number } }>;
    };
    weaknesses?: Array<{ description: Array<{ lang: string; value: string }> }>;
    configurations?: Array<{ nodes: Array<{ cpeMatch: Array<{ criteria: string; vulnerable: boolean }> }> }>;
    references?: Array<{ url: string; tags?: string[] }>;
    published?: string;
    lastModified?: string;
  };
}

interface NvdResponse {
  vulnerabilities: NvdCveItem[];
  totalResults: number;
  resultsPerPage: number;
  startIndex: number;
}

export class NvdAdapter extends BaseVmAdapter {
  readonly id = 'nvd';
  readonly name = 'NVD';
  private readonly apiKey: string | undefined;

  constructor(config: SourceConfig) {
    super(config);
    this.apiKey = config.auth_env ? process.env[config.auth_env] : undefined;
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();
    const records: Partial<CveRecord>[] = [];

    try {
      const lastModStartDate = new Date(Date.now() - 8 * 60 * 60 * 1000).toISOString();
      const lastModEndDate = new Date().toISOString();

      let startIndex = 0;
      const resultsPerPage = 200;
      let totalResults = Infinity;

      while (startIndex < totalResults) {
        const headers: Record<string, string> = {};
        if (this.apiKey) headers['apiKey'] = this.apiKey;

        const response = await httpFetch<NvdResponse>({
          url: this.config.url,
          params: { lastModStartDate, lastModEndDate, startIndex, resultsPerPage },
          headers,
          timeout: 60_000,
        });

        totalResults = response.totalResults;
        log.info(`NVD page: ${startIndex}/${totalResults}`);

        for (const item of response.vulnerabilities) {
          const normalized = this.normalize(item, fetchedAt);
          if (normalized) records.push(normalized);
        }

        startIndex += resultsPerPage;
        const delay = this.apiKey ? 600 : 6000;
        await new Promise((r) => setTimeout(r, delay));
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`NVD fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(item: NvdCveItem, fetchedAt: string): Partial<CveRecord> | null {
    const { cve } = item;
    if (!cve?.id) return null;
    const cveId = cve.id.toUpperCase();

    const cvssEntries: NonNullable<CveRecord['cvss']> = [];
    const m = cve.metrics;
    if (m?.cvssMetricV40) for (const e of m.cvssMetricV40) cvssEntries.push({ version: '4.0', vector: e.cvssData.vectorString, score: e.cvssData.baseScore, source: this.id });
    if (m?.cvssMetricV31) for (const e of m.cvssMetricV31) cvssEntries.push({ version: '3.1', vector: e.cvssData.vectorString, score: e.cvssData.baseScore, source: this.id, type: e.type === 'Primary' ? 'primary' : 'secondary' });
    if (m?.cvssMetricV30) for (const e of m.cvssMetricV30) cvssEntries.push({ version: '3.0', vector: e.cvssData.vectorString, score: e.cvssData.baseScore, source: this.id, type: e.type === 'Primary' ? 'primary' : 'secondary' });
    if (m?.cvssMetricV2) for (const e of m.cvssMetricV2) cvssEntries.push({ version: '2.0', vector: e.cvssData.vectorString, score: e.cvssData.baseScore, source: this.id });

    const cwes: NonNullable<CveRecord['cwe']> = [];
    if (cve.weaknesses) for (const w of cve.weaknesses) for (const d of w.description) if (d.value.startsWith('CWE-')) cwes.push({ id: d.value, source: this.id });

    const affected: NonNullable<CveRecord['affected_products']> = [];
    if (cve.configurations) for (const cfg of cve.configurations) for (const node of cfg.nodes) for (const match of node.cpeMatch) if (match.vulnerable) affected.push({ cpe: match.criteria, source: this.id });

    const references = cve.references?.map((r) => ({ url: r.url, tags: r.tags, source: this.id }));

    const primaryCvss = cvssEntries.length > 0 ? cvssEntries.sort((a, b) => parseFloat(b.version) - parseFloat(a.version))[0] : undefined;

    return {
      id: cveId,
      canonical_key: cveId,
      description: cve.descriptions?.find((d) => d.lang === 'en')?.value,
      cvss: cvssEntries.length > 0 ? cvssEntries : undefined,
      cvss_primary: primaryCvss,
      severity: scoreToBand(primaryCvss?.score),
      cwe: cwes.length > 0 ? cwes : undefined,
      affected_products: affected.length > 0 ? affected : undefined,
      references: references && references.length > 0 ? references : undefined,
      sources: [this.makeProvenance(fetchedAt, cve.lastModified)],
      date_published: cve.published,
      date_updated: cve.lastModified,
    };
  }
}
