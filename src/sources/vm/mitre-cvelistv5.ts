/**
 * ESIT VM Adapter: MITRE cvelistV5
 *
 * Primary CVE identity records from the CVE Program's official git repository.
 * Format: CVE JSON 5.x
 * Method: Git clone (shallow) + parse recent records
 * Auth: None
 * Layer: Identity (base record)
 */

import { execSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { CveRecord, scoreToBand } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('mitre-cvelistv5');

const DATA_DIR = resolve(process.cwd(), 'data', 'raw', 'mitre-cvelistv5');

interface CveJson5Container {
  cna?: {
    title?: string;
    descriptions?: Array<{ lang: string; value: string }>;
    affected?: Array<{
      vendor?: string;
      product?: string;
      versions?: Array<{
        version?: string;
        status?: string;
        lessThan?: string;
        lessThanOrEqual?: string;
        versionType?: string;
      }>;
    }>;
    metrics?: Array<{
      cvssV4_0?: { vectorString: string; baseScore: number };
      cvssV3_1?: { vectorString: string; baseScore: number };
      cvssV3_0?: { vectorString: string; baseScore: number };
      cvssV2_0?: { vectorString: string; baseScore: number };
    }>;
    problemTypes?: Array<{ descriptions: Array<{ type: string; cweId?: string; description: string }> }>;
    references?: Array<{ url: string; tags?: string[] }>;
  };
}

interface CveJson5Record {
  cveMetadata: {
    cveId: string;
    state: string;
    datePublished?: string;
    dateUpdated?: string;
    dateReserved?: string;
  };
  containers: CveJson5Container;
}

export class MitreCvelistV5Adapter extends BaseVmAdapter {
  readonly id = 'mitre_cvelistv5';
  readonly name = 'MITRE cvelistV5';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();
    const records: Partial<CveRecord>[] = [];

    try {
      // Clone or pull the repository (shallow, recent deltas only)
      await this.syncRepository();

      // Parse recent CVE records (last 7 days for incremental runs)
      const files = this.findRecentCveFiles();
      log.info(`Found ${files.length} CVE files to process`);

      for (const file of files) {
        try {
          const raw = readFileSync(file, 'utf-8');
          const cveJson: CveJson5Record = JSON.parse(raw);
          const normalized = this.normalize(cveJson, fetchedAt);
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
      log.info('Pulling latest changes from cvelistV5');
      execSync('git pull --depth=1 --ff-only', { cwd: DATA_DIR, timeout: 120_000 });
    } else {
      log.info('Cloning cvelistV5 (shallow)');
      execSync(
        `git clone --depth=1 --filter=blob:none --sparse ${this.config.url} ${DATA_DIR}`,
        { timeout: 180_000 }
      );
      // Sparse checkout only recent years
      const currentYear = new Date().getFullYear();
      const years = [currentYear - 1, currentYear].map(String);
      execSync(`git sparse-checkout set ${years.map((y) => `cves/${y}`).join(' ')}`, {
        cwd: DATA_DIR,
        timeout: 60_000,
      });
    }
  }

  private findRecentCveFiles(): string[] {
    const files: string[] = [];
    const currentYear = new Date().getFullYear();
    const yearsToScan = [String(currentYear - 1), String(currentYear)];

    for (const year of yearsToScan) {
      const yearDir = join(DATA_DIR, 'cves', year);
      if (!existsSync(yearDir)) continue;

      // Scan subdirectories (cves/YYYY/NNNNx/)
      const subdirs = readdirSync(yearDir, { withFileTypes: true })
        .filter((d) => d.isDirectory());

      for (const subdir of subdirs) {
        const subdirPath = join(yearDir, subdir.name);
        const cveFiles = readdirSync(subdirPath)
          .filter((f) => f.endsWith('.json'))
          .map((f) => join(subdirPath, f));
        files.push(...cveFiles);
      }
    }

    return files;
  }

  private normalize(raw: CveJson5Record, fetchedAt: string): Partial<CveRecord> | null {
    const { cveMetadata, containers } = raw;
    if (!cveMetadata?.cveId) return null;

    const cveId = cveMetadata.cveId.toUpperCase();
    const cna = containers.cna;
    if (!cna) return null;

    // Extract title and description
    const title = cna.title || cna.descriptions?.find((d) => d.lang === 'en')?.value || cveId;
    const description = cna.descriptions?.find((d) => d.lang === 'en')?.value;

    // Map state
    const stateMap: Record<string, CveRecord['state']> = {
      PUBLISHED: 'PUBLISHED',
      REJECTED: 'REJECTED',
      RESERVED: 'RESERVED',
    };
    const state = stateMap[cveMetadata.state] || 'PUBLISHED';

    // Extract CVSS
    const cvssEntries: CveRecord['cvss'] = [];
    if (cna.metrics) {
      for (const metric of cna.metrics) {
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
        if (metric.cvssV3_0) {
          cvssEntries.push({
            version: '3.0',
            vector: metric.cvssV3_0.vectorString,
            score: metric.cvssV3_0.baseScore,
            source: this.id,
          });
        }
        if (metric.cvssV2_0) {
          cvssEntries.push({
            version: '2.0',
            vector: metric.cvssV2_0.vectorString,
            score: metric.cvssV2_0.baseScore,
            source: this.id,
          });
        }
      }
    }

    // Extract CWE
    const cwes: CveRecord['cwe'] = [];
    if (cna.problemTypes) {
      for (const pt of cna.problemTypes) {
        for (const desc of pt.descriptions) {
          if (desc.cweId) {
            cwes.push({ id: desc.cweId, name: desc.description, source: this.id });
          }
        }
      }
    }

    // Extract affected products
    const affected: CveRecord['affected_products'] = [];
    if (cna.affected) {
      for (const a of cna.affected) {
        affected.push({
          vendor: a.vendor,
          product: a.product,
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

    // Extract references
    const references: CveRecord['references'] = cna.references?.map((r) => ({
      url: r.url,
      tags: r.tags,
      source: this.id,
    }));

    // Select primary CVSS
    const primaryCvss = cvssEntries.length > 0
      ? cvssEntries.sort((a, b) => parseFloat(b.version) - parseFloat(a.version))[0]
      : undefined;

    return {
      id: cveId,
      canonical_key: cveId,
      title: title.slice(0, 500),
      description,
      state,
      cvss: cvssEntries.length > 0 ? cvssEntries : undefined,
      cvss_primary: primaryCvss,
      severity: scoreToBand(primaryCvss?.score),
      cwe: cwes.length > 0 ? cwes : undefined,
      affected_products: affected.length > 0 ? affected : undefined,
      references: references && references.length > 0 ? references : undefined,
      sources: [this.makeProvenance(fetchedAt, cveMetadata.dateUpdated)],
      date_published: cveMetadata.datePublished,
      date_updated: cveMetadata.dateUpdated,
    };
  }
}
