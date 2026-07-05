/**
 * ESIT Configuration Loader
 * Reads and validates config/sources.yml.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import yaml from 'js-yaml';
import { SourceConfig, SourcesConfig } from './types.js';
import { createLogger } from './logger.js';

const log = createLogger('config');

let cachedConfig: SourcesConfig | null = null;

/**
 * Load the sources configuration file.
 */
export function loadSourcesConfig(configPath?: string): SourcesConfig {
  if (cachedConfig) return cachedConfig;

  const path = configPath || resolve(process.cwd(), 'config', 'sources.yml');
  log.info(`Loading sources config from ${path}`);

  const raw = readFileSync(path, 'utf-8');
  const parsed = yaml.load(raw) as SourcesConfig;

  cachedConfig = parsed;
  return parsed;
}

/**
 * Get enabled VM sources sorted by precedence.
 */
export function getEnabledVmSources(config?: SourcesConfig): [string, SourceConfig][] {
  const cfg = config || loadSourcesConfig();
  return Object.entries(cfg.vm_sources)
    .filter(([, source]) => source.enabled)
    .sort(([, a], [, b]) => (a.precedence ?? 99) - (b.precedence ?? 99));
}

/**
 * Get enabled TI sources.
 */
export function getEnabledTiSources(config?: SourcesConfig): [string, SourceConfig][] {
  const cfg = config || loadSourcesConfig();
  return Object.entries(cfg.ti_sources)
    .filter(([, source]) => source.enabled);
}

/**
 * Check if an API key is available for a source.
 */
export function hasApiKey(source: SourceConfig): boolean {
  if (source.auth === 'none') return true;
  if (!source.auth_env) return source.auth === 'none';
  return !!process.env[source.auth_env];
}

/**
 * Get the API key for a source (or undefined).
 */
export function getApiKey(source: SourceConfig): string | undefined {
  if (!source.auth_env) return undefined;
  return process.env[source.auth_env];
}
