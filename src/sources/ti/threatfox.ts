/**
 * ESIT TI Adapter: abuse.ch ThreatFox
 *
 * IOCs linked to malware families and campaigns.
 * Method: HTTP API (POST)
 * Auth: Optional (free Auth-Key)
 * Layer: IOC
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';
import { canonicalizeIoc } from './normalize-ioc.js';

const log = createLogger('threatfox');

interface ThreatFoxIoc {
  id: string;
  ioc: string;
  ioc_type: string;
  threat_type: string;
  malware?: string;
  malware_printable?: string;
  confidence_level?: number;
  first_seen?: string;
  last_seen?: string;
  tags?: string[];
  reference?: string;
}

interface ThreatFoxResponse {
  query_status: string;
  data?: ThreatFoxIoc[];
}

export class ThreatFoxAdapter extends BaseTiAdapter {
  readonly id = 'abusech_threatfox';
  readonly name = 'abuse.ch ThreatFox';
  private readonly authKey: string | undefined;

  constructor(config: SourceConfig) {
    super(config);
    this.authKey = config.auth_env ? process.env[config.auth_env] : undefined;
  }

  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      const headers: Record<string, string> = {};
      if (this.authKey) headers['Auth-Key'] = this.authKey;

      // Fetch IOCs from last 7 days
      const response = await httpFetch<ThreatFoxResponse>({
        url: this.config.url,
        method: 'POST',
        headers,
        data: { query: 'get_iocs', days: 7 },
        timeout: 60_000,
      });

      if (response.query_status !== 'ok' || !response.data) {
        throw new Error(`ThreatFox query failed: ${response.query_status}`);
      }

      log.info(`ThreatFox: ${response.data.length} IOCs`);

      const records: Partial<IocRecord>[] = [];
      for (const ioc of response.data) {
        const normalized = this.normalize(ioc, fetchedAt);
        if (normalized) records.push(normalized);
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`ThreatFox fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(raw: ThreatFoxIoc, fetchedAt: string): Partial<IocRecord> | null {
    const canonical = canonicalizeIoc(raw.ioc);
    if (!canonical) return null;

    const malware_families: string[] = [];
    if (raw.malware_printable) malware_families.push(raw.malware_printable);

    const tags: string[] = [...(raw.tags || [])];
    if (raw.threat_type) tags.push(raw.threat_type);

    return {
      canonical_key: `${canonical.type}:${canonical.value}`,
      type: canonical.type,
      value: canonical.value,
      display_value: canonical.display_value,
      hash_type: canonical.hash_type,
      status: 'confirmed',
      confidence: raw.confidence_level || 75,
      malware_families: malware_families.length > 0 ? malware_families : undefined,
      tags: tags.length > 0 ? tags : undefined,
      registrable_domain: canonical.registrable_domain,
      first_seen: raw.first_seen,
      last_seen: raw.last_seen,
      sources: [this.makeProvenance(fetchedAt, raw.id)],
    };
  }
}
