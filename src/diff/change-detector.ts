/**
 * ESIT Change Detector
 *
 * Compares current merged state against the previous snapshot to classify
 * each record as NEW / ENRICHED / UNCHANGED / EXPIRED / REACTIVATED.
 *
 * Design reference: §10 stage 4, §11.2
 */

import { DeltaRecord, FieldChange, ChangeType, VM_TRIGGERS, TI_TRIGGERS } from '../../schema/delta.schema.js';
import { CveRecord } from '../../schema/cve.schema.js';
import { IocRecord } from '../../schema/ioc.schema.js';
import { computeContentHash } from '../common/hash.js';
import { createLogger } from '../common/logger.js';

const log = createLogger('diff');

export interface Snapshot<T> {
  records: Map<string, T>;
  content_hashes: Map<string, string>;
}

export interface DiffResult<T> {
  deltas: DeltaRecord[];
  newSnapshot: Snapshot<T>;
  summary: {
    new: number;
    enriched: number;
    unchanged: number;
    expired: number;
    reactivated: number;
    total: number;
  };
}

/**
 * Detect changes between current merged records and previous snapshot.
 */
export function detectChanges<T extends CveRecord | IocRecord>(
  current: Map<string, T>,
  previous: Snapshot<T>,
  pipeline: 'vm' | 'ti',
  runId: string,
): DiffResult<T> {
  const now = new Date().toISOString();
  const deltas: DeltaRecord[] = [];
  const newSnapshot: Snapshot<T> = {
    records: new Map(),
    content_hashes: new Map(),
  };

  let counts = { new: 0, enriched: 0, unchanged: 0, expired: 0, reactivated: 0 };

  // Process current records
  for (const [key, record] of current) {
    const contentHash = record.content_hash || computeContentHash(record as unknown as Record<string, unknown>);
    newSnapshot.records.set(key, record);
    newSnapshot.content_hashes.set(key, contentHash);

    const prevHash = previous.content_hashes.get(key);
    const prevRecord = previous.records.get(key);

    if (!prevRecord) {
      // NEW: not seen before
      deltas.push({
        canonical_key: key,
        change_type: 'NEW',
        pipeline,
        run_id: runId,
        timestamp: now,
        triggers: detectNewTriggers(record, pipeline),
        record: record as any,
        content_hash: contentHash,
      });
      counts.new++;
    } else if (prevHash !== contentHash) {
      // ENRICHED: content changed
      const changedFields = computeFieldChanges(prevRecord, record);
      const triggers = detectEnrichmentTriggers(prevRecord, record, pipeline);

      deltas.push({
        canonical_key: key,
        change_type: 'ENRICHED',
        pipeline,
        run_id: runId,
        timestamp: now,
        changed_fields: changedFields,
        triggers,
        record: record as any,
        content_hash: contentHash,
        previous_content_hash: prevHash,
      });
      counts.enriched++;
    } else {
      // UNCHANGED
      counts.unchanged++;
    }
  }

  // Detect EXPIRED: keys in previous but not in current
  for (const [key, prevRecord] of previous.records) {
    if (!current.has(key)) {
      // Check if it was previously expired (don't re-expire)
      const isIoc = 'type' in prevRecord && 'value' in prevRecord;

      if (isIoc) {
        const iocRecord = prevRecord as unknown as IocRecord;
        const isExpired = iocRecord.expires_at && new Date(iocRecord.expires_at) < new Date();

        deltas.push({
          canonical_key: key,
          change_type: 'EXPIRED',
          pipeline,
          run_id: runId,
          timestamp: now,
          triggers: ['expired'],
          content_hash: previous.content_hashes.get(key),
        });
        counts.expired++;
      } else {
        // For VM records, expiry means withdrawn/removed
        deltas.push({
          canonical_key: key,
          change_type: 'EXPIRED',
          pipeline,
          run_id: runId,
          timestamp: now,
          triggers: ['removed_from_sources'],
          content_hash: previous.content_hashes.get(key),
        });
        counts.expired++;
      }
    }
  }

  const total = counts.new + counts.enriched + counts.unchanged + counts.expired + counts.reactivated;
  log.info(`Diff complete: ${counts.new} new, ${counts.enriched} enriched, ${counts.unchanged} unchanged, ${counts.expired} expired`, { total });

  return {
    deltas,
    newSnapshot,
    summary: { ...counts, total },
  };
}

/**
 * Compute field-level changes between two records.
 */
function computeFieldChanges<T>(prev: T, curr: T): FieldChange[] {
  const changes: FieldChange[] = [];
  const prevObj = prev as Record<string, unknown>;
  const currObj = curr as Record<string, unknown>;

  // Compare top-level fields
  const allKeys = new Set([...Object.keys(prevObj), ...Object.keys(currObj)]);
  const skipFields = new Set(['content_hash', 'updated_at', 'sources']);

  for (const field of allKeys) {
    if (skipFields.has(field)) continue;

    const prevVal = prevObj[field];
    const currVal = currObj[field];

    if (prevVal === undefined && currVal !== undefined) {
      changes.push({ field, action: 'added', after: currVal });
    } else if (prevVal !== undefined && currVal === undefined) {
      changes.push({ field, action: 'removed', before: prevVal });
    } else if (JSON.stringify(prevVal) !== JSON.stringify(currVal)) {
      changes.push({ field, action: 'modified', before: prevVal, after: currVal });
    }
  }

  return changes;
}

/**
 * Detect semantic triggers for new records.
 */
function detectNewTriggers<T>(record: T, pipeline: 'vm' | 'ti'): string[] {
  const triggers: string[] = [];

  if (pipeline === 'vm') {
    const cve = record as unknown as CveRecord;
    if (cve.known_exploited) triggers.push(VM_TRIGGERS.ADDED_TO_KEV);
    if (cve.severity === 'CRITICAL') triggers.push('critical_severity');
    if (cve.epss && cve.epss.score > 0.5) triggers.push(VM_TRIGGERS.EPSS_THRESHOLD_CROSSED);
  } else {
    const ioc = record as unknown as IocRecord;
    if (ioc.status === 'confirmed') triggers.push('confirmed_malicious');
    if (ioc.confidence && ioc.confidence >= 90) triggers.push('high_confidence');
  }

  return triggers;
}

/**
 * Detect semantic triggers for enrichment changes.
 */
function detectEnrichmentTriggers<T>(prev: T, curr: T, pipeline: 'vm' | 'ti'): string[] {
  const triggers: string[] = [];

  if (pipeline === 'vm') {
    const prevCve = prev as unknown as CveRecord;
    const currCve = curr as unknown as CveRecord;

    // KEV changes
    if (!prevCve.known_exploited && currCve.known_exploited) triggers.push(VM_TRIGGERS.ADDED_TO_KEV);
    if (prevCve.known_exploited && !currCve.known_exploited) triggers.push(VM_TRIGGERS.REMOVED_FROM_KEV);

    // CVSS changes
    if (prevCve.cvss_primary?.score !== currCve.cvss_primary?.score) triggers.push(VM_TRIGGERS.CVSS_CHANGED);

    // Severity changes
    if (prevCve.severity !== currCve.severity) triggers.push(VM_TRIGGERS.SEVERITY_CHANGED);

    // EPSS threshold crossing (crossed 0.5)
    if (prevCve.epss && currCve.epss) {
      if (prevCve.epss.score <= 0.5 && currCve.epss.score > 0.5) triggers.push(VM_TRIGGERS.EPSS_THRESHOLD_CROSSED);
    }

    // New affected products
    const prevProdCount = prevCve.affected_products?.length || 0;
    const currProdCount = currCve.affected_products?.length || 0;
    if (currProdCount > prevProdCount) triggers.push(VM_TRIGGERS.NEW_AFFECTED_PRODUCTS);

    // KEV due date set
    if (!prevCve.kev_due_date && currCve.kev_due_date) triggers.push(VM_TRIGGERS.KEV_DUE_DATE_SET);

    // State changed
    if (prevCve.state !== currCve.state) triggers.push(VM_TRIGGERS.STATE_CHANGED);
  } else {
    const prevIoc = prev as unknown as IocRecord;
    const currIoc = curr as unknown as IocRecord;

    // New corroborating source
    const prevSrcCount = prevIoc.sources?.length || 0;
    const currSrcCount = currIoc.sources?.length || 0;
    if (currSrcCount > prevSrcCount) triggers.push(TI_TRIGGERS.NEW_SOURCE);

    // Confidence changes
    const prevConf = prevIoc.confidence || 0;
    const currConf = currIoc.confidence || 0;
    if (currConf > prevConf) triggers.push(TI_TRIGGERS.CONFIDENCE_UP);
    if (currConf < prevConf) triggers.push(TI_TRIGGERS.CONFIDENCE_DOWN);

    // Status escalation
    const statusOrder = { potential: 0, suspected: 1, confirmed: 2 };
    if (statusOrder[currIoc.status] > statusOrder[prevIoc.status]) triggers.push(TI_TRIGGERS.STATUS_ESCALATED);
    if (statusOrder[currIoc.status] < statusOrder[prevIoc.status]) triggers.push(TI_TRIGGERS.STATUS_DEESCALATED);

    // last_seen refresh
    if (prevIoc.last_seen !== currIoc.last_seen) triggers.push(TI_TRIGGERS.LAST_SEEN_REFRESH);

    // New malware family
    const prevFamilies = new Set(prevIoc.malware_families || []);
    const currFamilies = currIoc.malware_families || [];
    if (currFamilies.some((f) => !prevFamilies.has(f))) triggers.push(TI_TRIGGERS.NEW_MALWARE_FAMILY);

    // New ATT&CK technique
    const prevTechs = new Set((prevIoc.attack_techniques || []).map((t) => t.id));
    if ((currIoc.attack_techniques || []).some((t) => !prevTechs.has(t.id))) triggers.push(TI_TRIGGERS.NEW_ATTACK_TECHNIQUE);
  }

  return triggers;
}
