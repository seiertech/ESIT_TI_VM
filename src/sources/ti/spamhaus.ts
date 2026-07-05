/**
 * ESIT TI Adapter: Spamhaus DROP/EDROP
 *
 * Hijacked/leased netblocks (CIDR).
 * Method: HTTP fetch (plaintext list)
 * Auth: None
 * Licence: Non-commercial (disabled by default, requires TDA approval)
 * Layer: IOC (CIDR)
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetchText } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';

const log = createLogger('spamhaus');

export class SpamhausAdapter extends BaseTiAdapter {
  readonly id = 'spamhaus_drop';
  readonly name = 'Spamhaus DROP/EDROP';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      // Fetch DROP list
      const dropText = await httpFetchText({ url: this.config.url, timeout: 30_000 });
      // Fetch EDROP list
      const edropText = await httpFetchText({
        url: 'https://www.spamhaus.org/drop/edrop.txt',
        timeout: 30_000,
      });

      const records: Partial<IocRecord>[] = [];

      for (const text of [dropText, edropText]) {
        const lines = text.split('\n')
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith(';'));

        for (const line of lines) {
          // Format: "IP/CIDR ; SBLnnnnn"
          const [cidr, sblRef] = line.split(';').map((s) => s.trim());
          if (!cidr || !cidr.includes('/')) continue;

          records.push({
            canonical_key: `cidr:${cidr}`,
            type: 'cidr',
            value: cidr,
            display_value: cidr.replace(/\./g, '[.]'),
            status: 'confirmed',
            confidence: 95,
            tags: ['drop', 'hijacked', 'spamhaus'],
            first_seen: fetchedAt,
            last_seen: fetchedAt,
            sources: [this.makeProvenance(fetchedAt, sblRef)],
          });
        }
      }

      log.info(`Spamhaus: ${records.length} CIDR blocks`);
      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`Spamhaus fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }
}
