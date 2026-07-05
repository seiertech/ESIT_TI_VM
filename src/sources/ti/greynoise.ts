/**
 * ESIT TI Adapter: GreyNoise (community)
 *
 * Internet scan/attack classification enrichment for IPs.
 * Method: HTTP API (per-IP lookup)
 * Auth: Required (free key)
 * Layer: Enrichment
 *
 * Note: This adapter enriches existing IP IOCs rather than fetching new ones.
 * It is called during the merge/enrichment phase, not during initial fetch.
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { httpFetch } from '../../common/http.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';

const log = createLogger('greynoise');

interface GreynoiseResponse {
  ip: string;
  noise: boolean;
  riot: boolean;
  classification: string;
  name: string;
  link: string;
  last_seen: string;
  message?: string;
}

export class GreynoiseAdapter extends BaseTiAdapter {
  readonly id = 'greynoise';
  readonly name = 'GreyNoise (community)';
  private readonly apiKey: string | undefined;

  constructor(config: SourceConfig) {
    super(config);
    this.apiKey = config.auth_env ? process.env[config.auth_env] : undefined;
  }

  /**
   * GreyNoise is an enrichment source — it doesn't produce IOCs on its own.
   * The fetch method here is a no-op; enrichment is done via enrichIp().
   */
  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    return {
      source: this.id,
      success: true,
      data: [],
      fetched_at: this.now(),
      record_count: 0,
      duration_ms: 0,
    };
  }

  /**
   * Enrich a single IP indicator with GreyNoise classification.
   */
  async enrichIp(ip: string): Promise<Partial<IocRecord> | null> {
    if (!this.apiKey) return null;

    try {
      const response = await httpFetch<GreynoiseResponse>({
        url: `${this.config.url}${ip}`,
        headers: { key: this.apiKey },
        timeout: 10_000,
        retries: 1,
      });

      const classification = response.classification as 'benign' | 'malicious' | 'unknown';

      return {
        greynoise: {
          classification,
          noise: response.noise,
          riot: response.riot,
          name: response.name || undefined,
          last_seen: response.last_seen || undefined,
        },
      };
    } catch (err) {
      log.debug(`GreyNoise lookup failed for ${ip}: ${(err as Error).message}`);
      return null;
    }
  }
}
