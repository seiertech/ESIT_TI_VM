/**
 * ESIT TI Source Adapters Index
 *
 * Factory function that instantiates all enabled TI adapters.
 */

import { SourceConfig } from '../../common/types.js';
import { TiSourceAdapter } from './base-adapter.js';
import { ThreatFoxAdapter } from './threatfox.js';
import { UrlhausAdapter } from './urlhaus.js';
import { MalwareBazaarAdapter } from './malwarebazaar.js';
import { FeodoAdapter } from './feodo.js';
import { OpenPhishAdapter } from './openphish.js';
import { SpamhausAdapter } from './spamhaus.js';
import { GreynoiseAdapter } from './greynoise.js';
import { OtxAdapter } from './otx.js';
import { MitreAttackAdapter } from './mitre-attack.js';

export { BaseTiAdapter } from './base-adapter.js';
export type { TiSourceAdapter } from './base-adapter.js';
export { GreynoiseAdapter } from './greynoise.js';
export { MitreAttackAdapter } from './mitre-attack.js';

const ADAPTER_MAP: Record<string, new (config: SourceConfig) => TiSourceAdapter> = {
  abusech_threatfox: ThreatFoxAdapter,
  abusech_urlhaus: UrlhausAdapter,
  abusech_malwarebazaar: MalwareBazaarAdapter,
  abusech_feodo: FeodoAdapter,
  openphish: OpenPhishAdapter,
  spamhaus_drop: SpamhausAdapter,
  greynoise: GreynoiseAdapter,
  alienvault_otx: OtxAdapter,
  mitre_attack: MitreAttackAdapter,
};

/**
 * Create adapter instances for all enabled TI sources.
 */
export function createTiAdapters(sources: Record<string, SourceConfig>): TiSourceAdapter[] {
  const adapters: TiSourceAdapter[] = [];

  for (const [key, config] of Object.entries(sources)) {
    const AdapterClass = ADAPTER_MAP[key];
    if (!AdapterClass) continue;

    const adapter = new AdapterClass(config);
    if (adapter.canRun()) {
      adapters.push(adapter);
    }
  }

  return adapters;
}
