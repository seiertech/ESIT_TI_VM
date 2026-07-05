/**
 * ESIT IOC Merge
 *
 * Multi-source dedup and merge for threat indicators.
 * Design reference: §8.3
 *
 * Rules:
 * - Key = type:canonicalized_value
 * - Multiple feeds for one indicator collapse to a single record
 * - sources[] accumulates all contributors
 * - Confidence is source-weighted average
 * - Status escalates (potential → suspected → confirmed) based on source count
 * - Enrichment (GreyNoise, ATT&CK) layered on top
 * - SHA-256 is canonical artifact identity; MD5/SHA-1 → related_hashes
 */

import { IocRecord } from '../../schema/ioc.schema.js';
import { computeContentHash } from '../common/hash.js';
import { createLogger } from '../common/logger.js';

const log = createLogger('ioc-merge');

/**
 * Source confidence weights (0-1).
 * Higher weight means the source contributes more to final confidence.
 */
const SOURCE_WEIGHTS: Record<string, number> = {
  abusech_threatfox: 0.9,
  abusech_urlhaus: 0.85,
  abusech_malwarebazaar: 0.9,
  abusech_feodo: 0.95,
  openphish: 0.8,
  spamhaus_drop: 0.95,
  alienvault_otx: 0.6,
  greynoise: 0.7,
};

/**
 * Status priority (higher = more certain).
 */
const STATUS_PRIORITY: Record<string, number> = {
  confirmed: 3,
  suspected: 2,
  potential: 1,
};

/**
 * Merge multiple partial IOC records (from different sources) into a single canonical record.
 */
export function mergeIocRecords(partials: Partial<IocRecord>[]): IocRecord {
  if (partials.length === 0) throw new Error('Cannot merge zero IOC records');

  const now = new Date().toISOString();
  const primary = partials[0]!;

  // Key and type from first partial (all should have the same canonical_key)
  const canonical_key = primary.canonical_key!;
  const type = primary.type!;
  const value = primary.value!;

  // Display value
  const display_value = primary.display_value || value;

  // Hash type (for hash indicators)
  const hash_type = primary.hash_type;

  // Related hashes: union
  const relatedHashSet = new Map<string, { type: any; value: string }>();
  for (const p of partials) {
    if (p.related_hashes) {
      for (const h of p.related_hashes) {
        relatedHashSet.set(`${h.type}:${h.value}`, h);
      }
    }
  }
  const related_hashes = relatedHashSet.size > 0 ? Array.from(relatedHashSet.values()) : undefined;

  // Status: highest priority across all sources
  const status = pickHighestStatus(partials);

  // Confidence: source-weighted average
  const confidence = computeWeightedConfidence(partials);

  // TLP: most restrictive
  const tlp = pickMostRestrictiveTlp(partials);

  // Malware families: union
  const malwareFamilySet = new Set<string>();
  for (const p of partials) {
    if (p.malware_families) p.malware_families.forEach((f) => malwareFamilySet.add(f));
  }
  const malware_families = malwareFamilySet.size > 0 ? Array.from(malwareFamilySet) : undefined;

  // ATT&CK techniques: union (dedup by ID)
  const techniqueMap = new Map<string, NonNullable<IocRecord['attack_techniques']>[0]>();
  for (const p of partials) {
    if (p.attack_techniques) {
      for (const t of p.attack_techniques) {
        if (!techniqueMap.has(t.id)) techniqueMap.set(t.id, t);
      }
    }
  }
  const attack_techniques = techniqueMap.size > 0 ? Array.from(techniqueMap.values()) : undefined;

  // Tags: union
  const tagSet = new Set<string>();
  for (const p of partials) {
    if (p.tags) p.tags.forEach((t) => tagSet.add(t));
  }
  const tags = tagSet.size > 0 ? Array.from(tagSet) : undefined;

  // Registrable domain: from first that has it
  const registrable_domain = partials.find((p) => p.registrable_domain)?.registrable_domain;

  // Timestamps: earliest first_seen, latest last_seen
  const first_seen = pickEarliestDate(partials.map((p) => p.first_seen));
  const last_seen = pickLatestDate(partials.map((p) => p.last_seen));

  // Expiry: compute from last_seen + TTL (default 30 days for IOCs)
  const IOC_TTL_DAYS = 30;
  const expires_at = last_seen
    ? new Date(new Date(last_seen).getTime() + IOC_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString()
    : undefined;

  // Sources: accumulate all
  const sources = partials.flatMap((p) => p.sources || []);

  // GreyNoise enrichment: take if available
  const greynoise = partials.find((p) => p.greynoise)?.greynoise;

  // Timestamps
  const created_at = pickEarliestDate(partials.map((p) => p.created_at)) || now;
  const updated_at = now;

  // Generate an ID
  const id = canonical_key;

  const merged: IocRecord = {
    id,
    canonical_key,
    type,
    value,
    display_value,
    hash_type,
    related_hashes,
    status,
    confidence,
    tlp,
    malware_families,
    attack_techniques,
    tags,
    registrable_domain,
    first_seen,
    last_seen,
    expires_at,
    sources,
    greynoise,
    created_at,
    updated_at,
  };

  // Compute content hash
  merged.content_hash = computeContentHash(merged as unknown as Record<string, unknown>);

  return merged;
}

/**
 * Merge all partial IOC records into a map of canonical IOC records.
 * Key = canonical_key (type:value)
 */
export function mergeAllIocRecords(
  allPartials: Map<string, Partial<IocRecord>[]>
): Map<string, IocRecord> {
  const merged = new Map<string, IocRecord>();
  let count = 0;

  for (const [key, partials] of allPartials) {
    try {
      merged.set(key, mergeIocRecords(partials));
      count++;
    } catch (err) {
      log.warn(`Failed to merge IOC ${key}`, { error: (err as Error).message });
    }
  }

  log.info(`Merged ${count} IOC records from ${allPartials.size} keys`);
  return merged;
}

// --- Helper functions ---

function pickHighestStatus(partials: Partial<IocRecord>[]): IocRecord['status'] {
  let highest: IocRecord['status'] = 'potential';
  let highestPriority = 0;

  for (const p of partials) {
    if (p.status) {
      const priority = STATUS_PRIORITY[p.status] || 0;
      if (priority > highestPriority) {
        highestPriority = priority;
        highest = p.status;
      }
    }
  }

  // Escalate based on number of corroborating sources
  const sourceCount = new Set(partials.flatMap((p) => p.sources || []).map((s) => s.name)).size;
  if (sourceCount >= 3 && highest === 'suspected') highest = 'confirmed';
  if (sourceCount >= 2 && highest === 'potential') highest = 'suspected';

  return highest;
}

function computeWeightedConfidence(partials: Partial<IocRecord>[]): number {
  let totalWeight = 0;
  let weightedSum = 0;

  for (const p of partials) {
    if (p.confidence === undefined) continue;
    const sourceName = p.sources?.[0]?.name || '';
    const weight = SOURCE_WEIGHTS[sourceName] ?? 0.5;
    weightedSum += p.confidence * weight;
    totalWeight += weight;
  }

  if (totalWeight === 0) return 50; // default confidence
  return Math.round(weightedSum / totalWeight);
}

function pickMostRestrictiveTlp(partials: Partial<IocRecord>[]): IocRecord['tlp'] | undefined {
  const TLP_ORDER: IocRecord['tlp'][] = ['TLP:RED', 'TLP:AMBER+STRICT', 'TLP:AMBER', 'TLP:GREEN', 'TLP:CLEAR'];

  for (const level of TLP_ORDER) {
    if (partials.some((p) => p.tlp === level)) return level;
  }
  return undefined;
}

function pickEarliestDate(dates: (string | undefined)[]): string | undefined {
  const valid = dates.filter((d): d is string => !!d).sort();
  return valid[0];
}

function pickLatestDate(dates: (string | undefined)[]): string | undefined {
  const valid = dates.filter((d): d is string => !!d).sort().reverse();
  return valid[0];
}
