/**
 * ESIT TI Adapter: abuse.ch Feodo Tracker
 *
 * Botnet C2 IP addresses (Dridex, Emotet, TrickBot, QakBot).
 * Method: HTTP fetch (JSON blocklist)
 * Auth: None
 * Layer: IOC (IP)
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';
import { canonicalizeIpv4 } from './normalize-ioc.js';

const log = createLogger('feodo');

interface FeodoEntry {
  ip_address: string;
  port: number;
  status: string;
  hostname?: string;
  as_number?: number;
  as_name?: string;
  country?: string;
  first_seen?: string;
  last_online?: string;
  malware?: string;
}

export class FeodoAdapter extends BaseTiAdapter {
  readonly id = 'abusech_feodo';
  readonly name = 'abuse.ch Feodo Tracker';

  constructor(config: SourceConfig) {
    super(config);
  }

  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      const data = await httpFetch<FeodoEntry[]>({ url: this.config.url, timeout: 30_000 });
      log.info(`Feodo: ${data.length} C2 IPs`);

      const records: Partial<IocRecord>[] = [];
      for (const entry of data) {
        const normalized = this.normalize(entry, fetchedAt);
        if (normalized) records.push(normalized);
      }

      return { source: this.id, success: true, data: records, fetched_at: fetchedAt, record_count: records.length, duration_ms: Date.now() - startTime };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`Feodo fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  private normalize(entry: FeodoEntry, fetchedAt: string): Partial<IocRecord> | null {
    if (!entry.ip_address) return null;

    const ip = canonicalizeIpv4(entry.ip_address);
    const value = entry.port ? `${ip}:${entry.port}` : ip;
    const type = entry.port ? 'ip:port' as const : 'ipv4' as const;

    const malware_families: string[] = [];
    if (entry.malware) malware_families.push(entry.malware);

    const tags: string[] = ['c2', 'botnet'];
    if (entry.country) tags.push(`country:${entry.country}`);

    const statusMap: Record<string, 'confirmed' | 'suspected'> = {
      online: 'confirmed',
      offline: 'suspected',
    };

    return {
      canonical_key: `${type}:${value}`,
      type,
      value,
      display_value: value.replace(/\./g, '[.]'),
      status: statusMap[entry.status] || 'confirmed',
      confidence: entry.status === 'online' ? 95 : 70,
      malware_families: malware_families.length > 0 ? malware_families : undefined,
      tags,
      first_seen: entry.first_seen,
      last_seen: entry.last_online,
      sources: [this.makeProvenance(fetchedAt, entry.ip_address)],
    };
  }
}
