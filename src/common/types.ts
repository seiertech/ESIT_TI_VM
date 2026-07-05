/**
 * ESIT Common Types
 * Shared type definitions used across the pipeline.
 */

export interface SourceConfig {
  name: string;
  url: string;
  format: string;
  method: string;
  cadence: string;
  auth: string;
  auth_env?: string;
  licence: string;
  layer: string;
  precedence?: number;
  enabled: boolean;
  rate_limit?: { with_key: string; without_key: string };
  ioc_types?: string[];
  attribution_required?: boolean;
  legal_note?: string;
  description: string;
}

export interface SourcesConfig {
  vm_sources: Record<string, SourceConfig>;
  ti_sources: Record<string, SourceConfig>;
}

export interface FetchResult<T = unknown> {
  source: string;
  success: boolean;
  data: T[];
  error?: string;
  fetched_at: string;
  record_count: number;
  duration_ms: number;
}

export interface SourceHealth {
  source: string;
  status: 'ok' | 'degraded' | 'failed' | 'skipped';
  record_count: number;
  fetched_at: string;
  duration_ms: number;
  error?: string;
  skipped_reason?: string;
}

export interface RunMeta {
  run_id: string;
  pipeline: 'vm' | 'ti';
  started_at: string;
  completed_at: string;
  duration_ms: number;
  sources: SourceHealth[];
  totals: {
    new: number;
    enriched: number;
    unchanged: number;
    expired: number;
    reactivated: number;
    total: number;
  };
  git_sha?: string;
}
