/**
 * ESIT VM Source Adapters Index
 *
 * Factory function that instantiates all enabled VM adapters.
 */

import { SourceConfig } from '../../common/types.js';
import { VmSourceAdapter } from './base-adapter.js';
import { MitreCvelistV5Adapter } from './mitre-cvelistv5.js';
import { CisaVulnrichmentAdapter } from './cisa-vulnrichment.js';
import { NvdAdapter } from './nvd.js';
import { RedHatAdapter } from './redhat.js';
import { CisaKevAdapter } from './cisa-kev.js';
import { VulnCheckKevAdapter } from './vulncheck-kev.js';
import { EpssAdapter } from './epss.js';
import { OsvAdapter } from './osv.js';
import { GhsaAdapter } from './ghsa.js';

export { BaseVmAdapter } from './base-adapter.js';
export type { VmSourceAdapter } from './base-adapter.js';

/**
 * Map of adapter constructors keyed by source config key.
 */
const ADAPTER_MAP: Record<string, new (config: SourceConfig) => VmSourceAdapter> = {
  mitre_cvelistv5: MitreCvelistV5Adapter,
  cisa_vulnrichment: CisaVulnrichmentAdapter,
  nvd: NvdAdapter,
  redhat_security: RedHatAdapter,
  cisa_kev: CisaKevAdapter,
  vulncheck_kev: VulnCheckKevAdapter,
  epss: EpssAdapter,
  osv: OsvAdapter,
  ghsa: GhsaAdapter,
};

/**
 * Create adapter instances for all enabled VM sources.
 * Sources that cannot run (missing required auth) are excluded.
 */
export function createVmAdapters(sources: Record<string, SourceConfig>): VmSourceAdapter[] {
  const adapters: VmSourceAdapter[] = [];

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
