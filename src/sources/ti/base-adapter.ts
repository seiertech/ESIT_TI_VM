/**
 * ESIT TI Source Adapter Base
 * Defines the interface all TI source adapters must implement.
 */

import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';

/**
 * Every TI source adapter implements this interface.
 */
export interface TiSourceAdapter {
  readonly id: string;
  readonly name: string;
  canRun(): boolean;
  fetch(): Promise<FetchResult<Partial<IocRecord>>>;
}

/**
 * Base class providing common functionality for TI adapters.
 */
export abstract class BaseTiAdapter implements TiSourceAdapter {
  abstract readonly id: string;
  abstract readonly name: string;

  constructor(protected readonly config: SourceConfig) {}

  canRun(): boolean {
    if (!this.config.enabled) return false;
    if (this.config.auth === 'none') return true;
    if (this.config.auth === 'optional-key') return true;
    if (this.config.auth === 'required-key') {
      return !!this.config.auth_env && !!process.env[this.config.auth_env];
    }
    return true;
  }

  abstract fetch(): Promise<FetchResult<Partial<IocRecord>>>;

  protected now(): string {
    return new Date().toISOString();
  }

  protected makeProvenance(fetchedAt: string, sourceRef?: string) {
    return {
      name: this.id,
      layer: this.config.layer as 'ioc' | 'enrichment' | 'ttp-context',
      fetched_at: fetchedAt,
      source_ref: sourceRef,
    };
  }
}
