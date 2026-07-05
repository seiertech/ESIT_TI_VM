/**
 * ESIT VM Adapter: GitHub Security Advisories (GHSA)
 *
 * OSS vulnerability advisories via GitHub GraphQL API.
 * Method: GraphQL
 * Auth: Optional (free GitHub token)
 * Layer: Identity (OSS)
 * Licence: CC-BY 4.0 (attribution required)
 */

import { CveRecord, scoreToBand } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseVmAdapter } from './base-adapter.js';

const log = createLogger('ghsa');

const GHSA_QUERY = `
query($first: Int!, $after: String, $updatedSince: DateTime) {
  securityAdvisories(first: $first, after: $after, updatedSince: $updatedSince, orderBy: {field: UPDATED_AT, direction: DESC}) {
    nodes {
      ghsaId
      summary
      description
      severity
      publishedAt
      updatedAt
      cvss { vectorString score }
      cwes(first: 5) { nodes { cweId name } }
      identifiers { type value }
      references { url }
      vulnerabilities(first: 20) {
        nodes {
          package { ecosystem name }
          vulnerableVersionRange
          firstPatchedVersion { identifier }
        }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}`;

interface GhsaNode {
  ghsaId: string;
  summary: string;
  description: string;
  severity: string;
  publishedAt: string;
  updatedAt: string;
  cvss?: { vectorString: string; score: number };
  cwes?: { nodes: Array<{ cweId: string; name: string }> };
  identifiers?: Array<{ type: string; value: string }>;
  references?: Array<{ url: string }>;
  vulnerabilities?: {
    nodes: Array<{
      package?: { ecosystem: string; name: string };
      vulnerableVersionRange?: string;
      firstPatchedVersion?: { identifier: string };
    }>;
  };
}

interface GhsaResponse {
  data: {
    securityAdvisories: {
      nodes: GhsaNode[];
      pageInfo: { hasNextPage: boolean; endCursor: string | null };
    };
  };
}

export class GhsaAdapter extends BaseVmAdapter {
  readonly id = 'ghsa';
  readonly name = 'GitHub Advisory (GHSA)';
  private readonly token: string | undefined;

  constructor(config: SourceConfig) {
    super(config);
    this.token = config.auth_env ? process.env[config.auth_env] : undefined;
  }

  override canRun(): boolean {
    // GHSA needs a token for GraphQL
    return this.config.enabled && !!this.token;
  }

  async fetch(): Promise<FetchResult<Partial<CveRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    if (!this.token) {
      log.warn('GHSA: No GITHUB_TOKEN, skipping');
      return { source: this.id, success: false, data: [], error: 'No GITHUB_TOKEN', fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }

    try {
      const records: Partial<CveRecord>[] = [];
      const updatedSince = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
      let after: string | null = null;
      let hasNextPage = true;

      while (hasNextPage) {
        const variables = { first: 100, after, updatedSince };
        const ghsaResp: GhsaResponse = await httpFetch<GhsaResponse>({
          url: this.config.url,
          method: 'POST',
          headers: { 'Authorization': `Bearer ${this.token}` },
          data: { query: GHSA_QUERY, variables },
          timeout: 30_000,
        });

        const advisories = ghsaResp.data.securityAdvisories;
        for (const node of advisories.nodes) {
          const normalized = this.normalize(node, fetchedAt);
          if (normalized) records.push(normalized);
        }

        hasNextPage = advisories.pageInfo.hasNextPage;
        after = advisories.pageInfo.endCursor;
        await new Promise((r) => setTimeout(r, 500));
      }

      log.info(`GHSA: ${records.length} advisories fetched`);
      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`GHSA fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(node: GhsaNode, fetchedAt: string): Partial<CveRecord> | null {
    if (!node.ghsaId) return null;

    // Determine primary key: prefer CVE, fallback to GHSA
    const cveId = node.identifiers?.find((i) => i.type === 'CVE')?.value?.toUpperCase();
    const primaryId = cveId || node.ghsaId;
    const aliases: string[] = [];
    if (cveId && node.ghsaId) aliases.push(node.ghsaId);
    if (!cveId) {
      const otherCve = node.identifiers?.filter((i) => i.type === 'CVE').map((i) => i.value.toUpperCase());
      if (otherCve) aliases.push(...otherCve);
    }

    const cvssEntries: NonNullable<CveRecord['cvss']> = [];
    if (node.cvss?.score && node.cvss.vectorString) {
      const version = node.cvss.vectorString.startsWith('CVSS:4') ? '4.0' :
                      node.cvss.vectorString.startsWith('CVSS:3.1') ? '3.1' : '3.0';
      cvssEntries.push({ version: version as '3.0' | '3.1' | '4.0', vector: node.cvss.vectorString, score: node.cvss.score, source: this.id });
    }

    const cwes: NonNullable<CveRecord['cwe']> = node.cwes?.nodes?.map((c) => ({
      id: c.cweId,
      name: c.name,
      source: this.id,
    })) || [];

    const affected: NonNullable<CveRecord['affected_products']> = [];
    if (node.vulnerabilities?.nodes) {
      for (const v of node.vulnerabilities.nodes) {
        if (v.package) {
          affected.push({
            vendor: v.package.ecosystem,
            product: v.package.name,
            versions: v.vulnerableVersionRange ? [{ version: v.vulnerableVersionRange, status: 'affected' }] : undefined,
            source: this.id,
          });
        }
      }
    }

    const references = node.references?.map((r) => ({ url: r.url, source: this.id }));
    const primaryCvss = cvssEntries[0];

    return {
      id: primaryId,
      canonical_key: primaryId,
      title: node.summary || undefined,
      description: node.description || undefined,
      aliases: aliases.length > 0 ? aliases : undefined,
      cvss: cvssEntries.length > 0 ? cvssEntries : undefined,
      cvss_primary: primaryCvss,
      severity: scoreToBand(primaryCvss?.score),
      cwe: cwes.length > 0 ? cwes : undefined,
      affected_products: affected.length > 0 ? affected : undefined,
      references: references && references.length > 0 ? references : undefined,
      sources: [this.makeProvenance(fetchedAt, node.updatedAt)],
      date_published: node.publishedAt,
      date_updated: node.updatedAt,
    };
  }
}
