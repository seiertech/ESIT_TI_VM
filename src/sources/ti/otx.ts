/**
 * ESIT TI Adapter: AlienVault OTX
 *
 * Community-sourced threat indicators with context.
 * Method: HTTP API
 * Auth: Required (free key)
 * Layer: IOC + context
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';
import { canonicalizeIoc } from './normalize-ioc.js';

const log = createLogger('otx');

interface OtxPulse {
  id: string;
  name: string;
  tags: string[];
  created: string;
  modified: string;
  indicators: OtxIndicator[];
  malware_families?: string[];
  attack_ids?: Array<{ id: string; name: string }>;
  tlp?: string;
}

interface OtxIndicator {
  id: number;
  indicator: string;
  type: string;
  created: string;
  title?: string;
  description?: string;
}

interface OtxResponse {
  results: OtxPulse[];
  next?: string;
  count: number;
}

export class OtxAdapter extends BaseTiAdapter {
  readonly id = 'alienvault_otx';
  readonly name = 'AlienVault OTX';
  private readonly apiKey: string | undefined;

  constructor(config: SourceConfig) {
    super(config);
    this.apiKey = config.auth_env ? process.env[config.auth_env] : undefined;
  }

  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    if (!this.apiKey) {
      log.warn('OTX: No API key, skipping');
      return { source: this.id, success: false, data: [], error: 'No OTX_API_KEY', fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }

    try {
      // Fetch modified pulses from last 24 hours
      const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

      const response = await httpFetch<OtxResponse>({
        url: `${this.config.url}`,
        headers: { 'X-OTX-API-KEY': this.apiKey },
        params: { modified_since: since, limit: 50 },
        timeout: 60_000,
      });

      log.info(`OTX: ${response.results.length} pulses, ${response.count} total`);

      const records: Partial<IocRecord>[] = [];
      for (const pulse of response.results) {
        for (const indicator of pulse.indicators) {
          const normalized = this.normalizeIndicator(indicator, pulse, fetchedAt);
          if (normalized) records.push(normalized);
        }
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`OTX fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalizeIndicator(indicator: OtxIndicator, pulse: OtxPulse, fetchedAt: string): Partial<IocRecord> | null {
    const canonical = canonicalizeIoc(indicator.indicator);
    if (!canonical) return null;

    const tags: string[] = [...(pulse.tags || [])];
    const malware_families = pulse.malware_families || [];

    const attack_techniques = pulse.attack_ids
      ?.filter((a) => a.id.startsWith('T'))
      .map((a) => ({ id: a.id, name: a.name })) || [];

    const tlpMap: Record<string, IocRecord['tlp']> = {
      white: 'TLP:CLEAR',
      green: 'TLP:GREEN',
      amber: 'TLP:AMBER',
      red: 'TLP:RED',
    };

    return {
      canonical_key: `${canonical.type}:${canonical.value}`,
      type: canonical.type,
      value: canonical.value,
      display_value: canonical.display_value,
      hash_type: canonical.hash_type,
      status: 'suspected',
      confidence: 60,
      tlp: pulse.tlp ? tlpMap[pulse.tlp.toLowerCase()] : undefined,
      malware_families: malware_families.length > 0 ? malware_families : undefined,
      attack_techniques: attack_techniques.length > 0 ? attack_techniques : undefined,
      tags: tags.length > 0 ? tags : undefined,
      registrable_domain: canonical.registrable_domain,
      first_seen: indicator.created,
      last_seen: pulse.modified,
      sources: [this.makeProvenance(fetchedAt, String(indicator.id))],
    };
  }
}
