/**
 * ESIT VM Adapter: CISA Vulnrichment
 *
 * CISA ADP enrichment data (CVSS, CWE, CPE, SSVC decisions).
 * Format: CVE JSON 5.x ADP containers
 * Method: Git clone (shallow)
 * Auth: None
 * Layer: Enrichment (highest precedence enrichment source)
 */

import { execSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { CveRecord, scoreToBand } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('cisa-vulnrichment');

const DATA_DIR = resolve(process.cwd(), 'data', 'raw', 'cisa-vulnrichment');

interface AdpContainer {
  providerMetadata?: { shortName: string };
  metrics?: Array<{
    cvssV4_0?: { vectorString: string; baseScore: number };
    cvssV3_1?: { vectorString: string; baseScore: number };
    other?: { type: string; content: Record<string, unknown> };
  }>;
  problemTypes?: Array<{ descriptions: Array<{ type: string; cweId?: string; description: string; lang: string }> }>;
  affected?: Array<{
    vendor?: string;
    product?: string;
    cpes?: string[];
    versions?: Array<{
      version?: string;
      status?: string;
      lessThan?: string;
      lessThanOrEqual?: string;
      versionType?: string;
    }>;
  }>;
}

interface VulnrichmentRecord {
  cveMetadata: { cveId: string; dateUpdated?: string };
  containers: {
    cna?: Record<string, unknown>;
    adp?: AdpContainer[];
  };
}

export class CisaVulnrichmentAdapter extends BaseVmAdapter {
  readonly id = 'cisa_vulnrichment';
  readonly name = 'CISA Vulnrichment';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();
    const records: Partial<CveRecord>[] = [];

    try {
      await this.syncRepository();
      const files = this.findCveFiles();
      log.info(`Found ${files.length} Vulnrichment files to process`);

      for (const file of files) {
        try {
          const raw = readFileSync(file, 'utf-8');
          const record: VulnrichmentRecord = JSON.parse(raw);
          const normalized = this.normalize(record, fetchedAt);
          if (normalized) records.push(normalized);
        } catch (err) {
          log.warn(`Failed to parse ${file}`, { error: (err as Error).message });
        }
      }

      return {
        source: this.id,
        success: true,
        data: records,
        fetched_at: fetchedAt,
        record_count: records.length,
        duration_ms: Date.now() - startTime,
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`Fetch failed: ${msg}`);
      return {
        source: this.id,
        success: false,
        data: [],
        error: msg,
        fetched_at: fetchedAt,
        record_count: 0,
        duration_ms: Date.now() - startTime,
      };
    }
  }

  private async syncRepository(): Promise<void> {
    if (!existsSync(DATA_DIR)) {
      mkdirSync(DATA_DIR, { recursive: true });
    }

    const gitDir = join(DATA_DIR, '.git');
    if (existsSync(gitDir)) {
      log.info('Pulling latest Vulnrichment changes');
      execSync('git pull --depth=1 --ff-only', { cwd: DATA_DIR, timeout: 120_000 });
    } else {
      log.info('Cloning Vulnrichment (shallow)');
      execSync(`git clone --depth=1 ${this.config.url} ${DATA_DIR}`, { timeout: 180_000 });
    }
  }

  private findCveFiles(): string[] {
    const files: string[] = [];
    const currentYear = new Date().getFullYear();
    const yearsToScan = [String(currentYear - 1), String(currentYear)];

    for (const year of yearsToScan) {
      const yearDir = join(DATA_DIR, year);
      if (!existsSync(yearDir)) continue;

      const cveFiles = readdirSync(yearDir, { recursive: true })
        .filter((f) => String(f).endsWith('.json'))
        .map((f) => join(yearDir, String(f)));
      files.push(...cveFiles);
    }

    return files;
  }

  private normalize(raw: VulnrichmentRecord, fetchedAt: string): Partial<CveRecord> | null {
    const cveId = raw.cveMetadata?.cveId?.toUpperCase();
    if (!cveId) return null;

    // Find the CISA ADP container
    const cisaAdp = raw.containers.adp?.find(
      (adp) => adp.providerMetadata?.shortName === 'CISA-ADP'
    ) || raw.containers.adp?.[0];

    if (!cisaAdp) return null;

    // Extract CVSS from ADP metrics
    const cvssEntries: NonNullable<CveRecord['cvss']> = [];
    if (cisaAdp.metrics) {
      for (const metric of cisaAdp.metrics) {
        if (metric.cvssV4_0) {
          cvssEntries.push({
            version: '4.0',
            vector: metric.cvssV4_0.vectorString,
            score: metric.cvssV4_0.baseScore,
            source: this.id,
          });
        }
        if (metric.cvssV3_1) {
          cvssEntries.push({
            version: '3.1',
            vector: metric.cvssV3_1.vectorString,
            score: metric.cvssV3_1.baseScore,
            source: this.id,
          });
        }
      }
    }

    // Extract CWE from ADP
    const cwes: NonNullable<CveRecord['cwe']> = [];
    if (cisaAdp.problemTypes) {
      for (const pt of cisaAdp.problemTypes) {
        for (const desc of pt.descriptions) {
          if (desc.cweId) {
            cwes.push({ id: desc.cweId, name: desc.description, source: this.id });
          }
        }
      }
    }

    // Extract affected products with CPE
    const affected: NonNullable<CveRecord['affected_products']> = [];
    if (cisaAdp.affected) {
      for (const a of cisaAdp.affected) {
        affected.push({
          vendor: a.vendor,
          product: a.product,
          cpe: a.cpes?.[0],
          versions: a.versions?.map((v) => ({
            version: v.version,
            status: (v.status as 'affected' | 'unaffected' | 'unknown') || 'affected',
            lessThan: v.lessThan,
            lessThanOrEqual: v.lessThanOrEqual,
            versionType: v.versionType,
          })),
          source: this.id,
        });
      }
    }

    const primaryCvss = cvssEntries.length > 0
      ? cvssEntries.sort((a, b) => parseFloat(b.version) - parseFloat(a.version))[0]
      : undefined;

    return {
      id: cveId,
      canonical_key: cveId,
      cvss: cvssEntries.length > 0 ? cvssEntries : undefined,
      cvss_primary: primaryCvss,
      severity: scoreToBand(primaryCvss?.score),
      cwe: cwes.length > 0 ? cwes : undefined,
      affected_products: affected.length > 0 ? affected : undefined,
      sources: [this.makeProvenance(fetchedAt, raw.cveMetadata.dateUpdated)],
    };
  }
}
