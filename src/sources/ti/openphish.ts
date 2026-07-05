/**
 * ESIT TI Adapter: OpenPhish
 *
 * Active phishing URLs (community feed).
 * Method: HTTP fetch (plaintext URL list)
 * Auth: None
 * Layer: IOC (URLs)
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetchText } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';
import { canonicalizeIoc } from './normalize-ioc.js';

const log = createLogger('openphish');

export class OpenPhishAdapter extends BaseTiAdapter {
  readonly id = 'openphish';
  readonly name = 'OpenPhish (community)';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      const text = await httpFetchText({
        url: this.config.url,
        timeout: 30_000,
      });

      const urls = text.split('\n').map((l) => l.trim()).filter(Boolean);
      log.info(`OpenPhish: ${urls.length} phishing URLs`);

      const records: Partial<IocRecord>[] = [];
      for (const url of urls) {
        const canonical = canonicalizeIoc(url, 'url');
        if (!canonical) continue;

        records.push({
          canonical_key: `url:${canonical.value}`,
          type: 'url',
          value: canonical.value,
          display_value: canonical.display_value,
          status: 'confirmed',
          confidence: 80,
          tags: ['phishing'],
          registrable_domain: canonical.registrable_domain,
          first_seen: fetchedAt,
          last_seen: fetchedAt,
          sources: [this.makeProvenance(fetchedAt)],
        });
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`OpenPhish fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }
}
