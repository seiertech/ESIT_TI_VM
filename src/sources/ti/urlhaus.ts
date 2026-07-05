/**
 * ESIT TI Adapter: abuse.ch URLhaus
 *
 * Malicious URLs used for malware distribution.
 * Method: HTTP API
 * Auth: Optional
 * Layer: IOC (URLs)
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';
import { canonicalizeIoc } from './normalize-ioc.js';

const log = createLogger('urlhaus');

interface UrlhausEntry {
  id: string;
  url: string;
  url_status: string;
  threat?: string;
  tags?: string[];
  date_added: string;
  last_online?: string;
  reporter?: string;
}

interface UrlhausResponse {
  query_status: string;
  urls?: UrlhausEntry[];
}

export class UrlhausAdapter extends BaseTiAdapter {
  readonly id = 'abusech_urlhaus';
  readonly name = 'abuse.ch URLhaus';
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

      const response = await httpFetch<UrlhausResponse>({
        url: `${this.config.url}urls/recent/`,
        method: 'POST',
        headers,
        data: {},
        timeout: 60_000,
      });

      if (response.query_status !== 'ok' || !response.urls) {
        throw new Error(`URLhaus query failed: ${response.query_status}`);
      }

      log.info(`URLhaus: ${response.urls.length} URLs`);

      const records: Partial<IocRecord>[] = [];
      for (const entry of response.urls) {
        const normalized = this.normalize(entry, fetchedAt);
        if (normalized) records.push(normalized);
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`URLhaus fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(raw: UrlhausEntry, fetchedAt: string): Partial<IocRecord> | null {
    const canonical = canonicalizeIoc(raw.url, 'url');
    if (!canonical) return null;

    const statusMap: Record<string, 'confirmed' | 'suspected'> = {
      online: 'confirmed',
      offline: 'suspected',
    };

    const tags: string[] = [...(raw.tags || [])];
    if (raw.threat) tags.push(raw.threat);

    return {
      canonical_key: `url:${canonical.value}`,
      type: 'url',
      value: canonical.value,
      display_value: canonical.display_value,
      status: statusMap[raw.url_status] || 'suspected',
      confidence: raw.url_status === 'online' ? 85 : 60,
      tags: tags.length > 0 ? tags : undefined,
      registrable_domain: canonical.registrable_domain,
      first_seen: raw.date_added,
      last_seen: raw.last_online || raw.date_added,
      sources: [this.makeProvenance(fetchedAt, raw.id)],
    };
  }
}
