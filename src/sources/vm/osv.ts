/**
 * ESIT VM Adapter: OSV.dev
 *
 * Open-source vulnerability database with ecosystem-specific identifiers.
 * Method: HTTP API
 * Auth: None
 * Layer: Identity (OSS)
 */

import { CveRecord } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('osv');

interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified: string;
  published: string;
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{
    package?: { ecosystem: string; name: string; purl?: string };
    ranges?: Array<{ type: string; events: Array<{ introduced?: string; fixed?: string }> }>;
    versions?: string[];
  }>;
  references?: Array<{ type: string; url: string }>;
}

interface OsvQueryResponse {
  vulns: OsvVulnerability[];
  next_page_token?: string;
}

export class OsvAdapter extends BaseVmAdapter {
  readonly id = 'osv';
  readonly name = 'OSV.dev';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();
    const records: Partial<CveRecord>[] = [];

    try {
      // Query recently modified vulns across key ecosystems
      const ecosystems = ['PyPI', 'npm', 'Go', 'crates.io', 'Maven', 'NuGet'];

      for (const ecosystem of ecosystems) {
        const modified_since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

        try {
          const response = await httpFetch<OsvQueryResponse>({
            url: `${this.config.url}`,
            method: 'POST',
            data: { package: { ecosystem }, modified_since },
            timeout: 30_000,
          });

          for (const vuln of response.vulns || []) {
            const normalized = this.normalize(vuln, fetchedAt);
            if (normalized) records.push(normalized);
          }
        } catch (err) {
          log.warn(`OSV: Failed to fetch ${ecosystem}`, { error: (err as Error).message });
        }

        await new Promise((r) => setTimeout(r, 500));
      }

      log.info(`OSV: ${records.length} records from ${ecosystems.length} ecosystems`);
      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`OSV fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(vuln: OsvVulnerability, fetchedAt: string): Partial<CveRecord> | null {
    if (!vuln.id) return null;

    // Determine primary ID: prefer CVE alias, fallback to OSV ID
    const cveAlias = vuln.aliases?.find((a) => a.startsWith('CVE-'));
    const primaryId = cveAlias?.toUpperCase() || vuln.id;
    const aliases = vuln.aliases?.filter((a) => a !== primaryId) || [];
    if (!cveAlias) aliases.unshift(vuln.id);

    const affected: NonNullable<CveRecord['affected_products']> = [];
    if (vuln.affected) {
      for (const a of vuln.affected) {
        if (a.package) {
          affected.push({
            vendor: a.package.ecosystem,
            product: a.package.name,
            versions: a.versions?.map((v) => ({ version: v, status: 'affected' as const })),
            source: this.id,
          });
        }
      }
    }

    const references = vuln.references?.map((r) => ({
      url: r.url,
      tags: [r.type.toLowerCase()],
      source: this.id,
    }));

    return {
      id: primaryId,
      canonical_key: primaryId,
      title: vuln.summary || undefined,
      description: vuln.details || undefined,
      aliases: aliases.length > 0 ? aliases : undefined,
      affected_products: affected.length > 0 ? affected : undefined,
      references: references && references.length > 0 ? references : undefined,
      sources: [this.makeProvenance(fetchedAt, vuln.modified)],
      date_published: vuln.published,
      date_updated: vuln.modified,
    };
  }
}
