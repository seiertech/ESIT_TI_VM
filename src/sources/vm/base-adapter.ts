/**
 * ESIT VM Source Adapter Base
 * Defines the interface all VM source adapters must implement.
 */

import { CveRecord } from '../../../schema/cve.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';

/**
 * Every VM source adapter implements this interface.
 * Each adapter is responsible for:
 * 1. Fetching raw data from its source
 * 2. Normalizing it into partial CveRecord objects
 * 3. Handling its own authentication and error recovery
 */
export interface VmSourceAdapter {
  /** Source identifier matching config key */
  readonly id: string;

  /** Human-readable source name */
  readonly name: string;

  /** Whether this source can run (has required auth, etc.) */
  canRun(): boolean;

  /**
   * Fetch and normalize records from this source.
   * Returns partial CVE records that will be merged by the merge stage.
   * Adapters should handle their own retries and rate limiting.
   */
  fetch(): Promise<FetchResult<Partial<CveRecord>>>;
}

/**
 * Base class providing common functionality for VM adapters.
 */
export abstract class BaseVmAdapter implements VmSourceAdapter {
  abstract readonly id: string;
  abstract readonly name: string;

  constructor(protected readonly config: SourceConfig) {}

  canRun(): boolean {
    if (!this.config.enabled) return false;
    if (this.config.auth === 'none') return true;
    if (this.config.auth === 'optional-key') return true; // runs with or without key
    if (this.config.auth === 'required-key') {
      return !!this.config.auth_env && !!process.env[this.config.auth_env];
    }
    return true;
  }

  abstract fetch(): Promise<FetchResult<Partial<CveRecord>>>;

  protected now(): string {
    return new Date().toISOString();
  }

  protected makeProvenance(fetchedAt: string, recordUpdated?: string) {
    return {
      name: this.id,
      layer: this.config.layer as 'identity' | 'enrichment' | 'signal',
      fetched_at: fetchedAt,
      record_updated: recordUpdated,
    };
  }
}
