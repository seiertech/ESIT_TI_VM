/**
 * ESIT TI Adapter: MITRE ATT&CK
 *
 * Adversary TTPs for context enrichment (technique mapping).
 * Method: Git clone (STIX JSON)
 * Auth: None
 * Layer: TTP context
 *
 * This adapter builds a lookup table of ATT&CK techniques
 * for enriching IOC records, not producing IOCs itself.
 */

import { execSync } from 'node:child_process';
import { existsSync, readFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { IocRecord } from '../../../schema/ioc.schema.js';
import { FetchResult, SourceConfig } from '../../common/types.js';
import { createLogger } from '../../common/logger.js';
import { BaseTiAdapter } from './base-adapter.js';

const log = createLogger('mitre-attack');

const DATA_DIR = resolve(process.cwd(), 'data', 'raw', 'mitre-attack');

export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
  description?: string;
}

export class MitreAttackAdapter extends BaseTiAdapter {
  readonly id = 'mitre_attack';
  readonly name = 'MITRE ATT&CK';

  private techniqueLookup: Map<string, AttackTechnique> = new Map();

  constructor(config: SourceConfig) {
    super(config);
  }

  /**
   * ATT&CK is a context/enrichment source — it provides the technique
   * lookup table rather than IOCs. Fetch syncs the repo and builds the map.
   */
  async fetch(): Promise<FetchResult<Partial<IocRecord>>> {
    const startTime = Date.now();
    const fetchedAt = this.now();

    try {
      await this.syncRepository();
      await this.buildTechniqueLookup();

      log.info(`ATT&CK: ${this.techniqueLookup.size} techniques loaded`);

      return {
        source: this.id,
        success: true,
        data: [],
        fetched_at: fetchedAt,
        record_count: this.techniqueLookup.size,
        duration_ms: Date.now() - startTime,
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      log.error(`ATT&CK fetch failed: ${msg}`);
      return { source: this.id, success: false, data: [], error: msg, fetched_at: fetchedAt, record_count: 0, duration_ms: Date.now() - startTime };
    }
  }

  /**
   * Look up a technique by MITRE ATT&CK ID.
   */
  getTechnique(id: string): AttackTechnique | undefined {
    return this.techniqueLookup.get(id);
  }

  /**
   * Get all loaded techniques.
   */
  getAllTechniques(): AttackTechnique[] {
    return Array.from(this.techniqueLookup.values());
  }

  private async syncRepository(): Promise<void> {
    if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

    const gitDir = join(DATA_DIR, '.git');
    if (existsSync(gitDir)) {
      execSync('git pull --depth=1 --ff-only', { cwd: DATA_DIR, timeout: 120_000 });
    } else {
      execSync(`git clone --depth=1 ${this.config.url} ${DATA_DIR}`, { timeout: 180_000 });
    }
  }

  private async buildTechniqueLookup(): Promise<void> {
    this.techniqueLookup.clear();

    // Read enterprise ATT&CK STIX bundle
    const stixPath = join(DATA_DIR, 'enterprise-attack', 'enterprise-attack.json');
    if (!existsSync(stixPath)) {
      log.warn('ATT&CK STIX bundle not found');
      return;
    }

    const raw = readFileSync(stixPath, 'utf-8');
    const bundle = JSON.parse(raw) as { objects: StixObject[] };

    for (const obj of bundle.objects) {
      if (obj.type !== 'attack-pattern') continue;

      const techId = obj.external_references?.find((r) => r.source_name === 'mitre-attack')?.external_id;
      if (!techId) continue;

      const tactic = obj.kill_chain_phases?.[0]?.phase_name || 'unknown';

      this.techniqueLookup.set(techId, {
        id: techId,
        name: obj.name,
        tactic,
        description: obj.description?.slice(0, 200),
      });
    }
  }
}

interface StixObject {
  type: string;
  name: string;
  description?: string;
  external_references?: Array<{ source_name: string; external_id: string }>;
  kill_chain_phases?: Array<{ kill_chain_name: string; phase_name: string }>;
}
