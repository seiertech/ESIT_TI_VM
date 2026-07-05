/**
 * ESIT Jira Mapper
 *
 * Maps canonical records to Jira-shaped import records.
 * Design reference: §11.3
 *
 * Produces records ready for the Jira connector:
 * - VM → Vulnerability issue type
 * - TI → Indicator issue type
 *
 * The connector uses delta-driven upsert keyed on custom fields:
 * - VM: CVE-Key custom field
 * - TI: Indicator-Key custom field (type:value)
 */

import { writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { CveRecord } from '../../schema/cve.schema.js';
import { IocRecord } from '../../schema/ioc.schema.js';
import { DeltaRecord } from '../../schema/delta.schema.js';
import { createLogger } from '../common/logger.js';

const log = createLogger('jira-mapper');

// --- Jira-shaped output types ---

export interface JiraVulnRecord {
  issue_type: 'Vulnerability';
  action: 'CREATE' | 'ENRICH' | 'CLOSE';
  custom_fields: {
    'CVE-Key': string;
  };
  summary: string;
  description: string;
  priority: string;
  labels: string[];
  due_date?: string;
  components?: string[];
  comment?: string;
  content_hash: string;
}

export interface JiraIocRecord {
  issue_type: 'Indicator';
  action: 'CREATE' | 'ENRICH' | 'CLOSE';
  custom_fields: {
    'Indicator-Key': string;
  };
  summary: string;
  description: string;
  priority: string;
  labels: string[];
  due_date?: string;
  components?: string[];
  comment?: string;
  content_hash: string;
}

// --- Priority mapping ---

function severityToPriority(severity?: string): string {
  switch (severity) {
    case 'CRITICAL': return 'Highest';
    case 'HIGH': return 'High';
    case 'MEDIUM': return 'Medium';
    case 'LOW': return 'Low';
    case 'NONE': return 'Lowest';
    default: return 'Medium';
  }
}

function confidenceToPriority(confidence?: number, status?: string): string {
  if (status === 'confirmed' && confidence && confidence >= 80) return 'High';
  if (status === 'confirmed') return 'Medium';
  if (status === 'suspected') return 'Medium';
  return 'Low';
}

// --- CVE → Jira mapping ---

function mapCveToJira(record: CveRecord, action: 'CREATE' | 'ENRICH' | 'CLOSE'): JiraVulnRecord {
  const labels: string[] = [];
  if (record.known_exploited) labels.push('KEV', 'ActivelyExploited');
  if (record.severity) labels.push(record.severity);
  if (record.kev_sources) record.kev_sources.forEach((s) => labels.push(`KEV-${s}`));
  if (record.epss && record.epss.score > 0.5) labels.push('HighEPSS');

  // Build description
  const descParts: string[] = [];
  if (record.description) descParts.push(record.description.slice(0, 1000));
  descParts.push('');
  descParts.push(`*Severity:* ${record.severity || 'Unknown'}`);
  if (record.cvss_primary) {
    descParts.push(`*CVSS:* ${record.cvss_primary.score} (v${record.cvss_primary.version}) - ${record.cvss_primary.vector}`);
  }
  if (record.epss) {
    descParts.push(`*EPSS:* ${(record.epss.score * 100).toFixed(1)}% (percentile: ${(record.epss.percentile * 100).toFixed(0)}%)`);
  }
  if (record.known_exploited) {
    descParts.push(`*Known Exploited:* Yes (${record.kev_sources?.join(', ')})`);
    if (record.kev_due_date) descParts.push(`*KEV Due Date:* ${record.kev_due_date}`);
  }
  if (record.affected_products && record.affected_products.length > 0) {
    descParts.push('');
    descParts.push('*Affected Products:*');
    for (const ap of record.affected_products.slice(0, 10)) {
      descParts.push(`- ${ap.vendor || 'Unknown'}/${ap.product || 'Unknown'}${ap.cpe ? ` (${ap.cpe})` : ''}`);
    }
  }
  descParts.push('');
  descParts.push(`*Sources:* ${record.sources.map((s) => s.name).join(', ')}`);

  const priority = record.known_exploited ? 'Highest' : severityToPriority(record.severity);

  return {
    issue_type: 'Vulnerability',
    action,
    custom_fields: { 'CVE-Key': record.canonical_key },
    summary: `[${record.id}] ${record.title || 'Vulnerability'}`.slice(0, 255),
    description: descParts.join('\n'),
    priority,
    labels,
    due_date: record.kev_due_date,
    content_hash: record.content_hash || '',
  };
}

// --- IOC → Jira mapping ---

function mapIocToJira(record: IocRecord, action: 'CREATE' | 'ENRICH' | 'CLOSE'): JiraIocRecord {
  const labels: string[] = [record.type, record.status];
  if (record.malware_families) record.malware_families.forEach((f) => labels.push(f));
  if (record.tags) record.tags.slice(0, 5).forEach((t) => labels.push(t));
  if (record.confidence && record.confidence >= 90) labels.push('HighConfidence');

  // Build description
  const descParts: string[] = [];
  descParts.push(`*Type:* ${record.type}`);
  descParts.push(`*Value:* ${record.display_value || record.value}`);
  descParts.push(`*Status:* ${record.status}`);
  descParts.push(`*Confidence:* ${record.confidence || 'Unknown'}%`);
  if (record.malware_families && record.malware_families.length > 0) {
    descParts.push(`*Malware:* ${record.malware_families.join(', ')}`);
  }
  if (record.attack_techniques && record.attack_techniques.length > 0) {
    descParts.push(`*ATT&CK:* ${record.attack_techniques.map((t) => `${t.id} (${t.name || ''})`).join(', ')}`);
  }
  if (record.first_seen) descParts.push(`*First Seen:* ${record.first_seen}`);
  if (record.last_seen) descParts.push(`*Last Seen:* ${record.last_seen}`);
  if (record.related_hashes && record.related_hashes.length > 0) {
    descParts.push('');
    descParts.push('*Related Hashes:*');
    for (const h of record.related_hashes) descParts.push(`- ${h.type}: ${h.value}`);
  }
  if (record.greynoise) {
    descParts.push(`*GreyNoise:* ${record.greynoise.classification} (noise: ${record.greynoise.noise}, riot: ${record.greynoise.riot})`);
  }
  descParts.push('');
  descParts.push(`*Sources:* ${record.sources.map((s) => s.name).join(', ')}`);

  return {
    issue_type: 'Indicator',
    action,
    custom_fields: { 'Indicator-Key': record.canonical_key },
    summary: `[${record.type.toUpperCase()}] ${record.display_value || record.value}`.slice(0, 255),
    description: descParts.join('\n'),
    priority: confidenceToPriority(record.confidence, record.status),
    labels,
    due_date: record.expires_at?.split('T')[0],
    components: record.malware_families?.slice(0, 3),
    content_hash: record.content_hash || '',
  };
}

// --- Public API ---

/**
 * Map VM deltas to Jira-shaped records.
 */
export function mapVmDeltasToJira(deltas: DeltaRecord[]): JiraVulnRecord[] {
  const results: JiraVulnRecord[] = [];

  for (const delta of deltas) {
    if (delta.change_type === 'UNCHANGED') continue;

    const record = delta.record as CveRecord | undefined;
    let action: 'CREATE' | 'ENRICH' | 'CLOSE';

    switch (delta.change_type) {
      case 'NEW': action = 'CREATE'; break;
      case 'ENRICHED': case 'REACTIVATED': action = 'ENRICH'; break;
      case 'EXPIRED': action = 'CLOSE'; break;
      default: continue;
    }

    if (action === 'CLOSE') {
      results.push({
        issue_type: 'Vulnerability',
        action: 'CLOSE',
        custom_fields: { 'CVE-Key': delta.canonical_key },
        summary: `[${delta.canonical_key}] Closed`,
        description: 'Record expired or withdrawn from sources.',
        priority: 'Lowest',
        labels: ['auto-closed'],
        content_hash: delta.content_hash || '',
        comment: `Automatically closed: ${delta.triggers?.join(', ') || 'expired'}`,
      });
    } else if (record) {
      const jira = mapCveToJira(record, action);
      if (action === 'ENRICH' && delta.triggers && delta.triggers.length > 0) {
        jira.comment = `Enrichment triggers: ${delta.triggers.join(', ')}`;
      }
      results.push(jira);
    }
  }

  log.info(`Mapped ${results.length} VM records to Jira format`);
  return results;
}

/**
 * Map TI deltas to Jira-shaped records.
 */
export function mapTiDeltasToJira(deltas: DeltaRecord[]): JiraIocRecord[] {
  const results: JiraIocRecord[] = [];

  for (const delta of deltas) {
    if (delta.change_type === 'UNCHANGED') continue;

    const record = delta.record as IocRecord | undefined;
    let action: 'CREATE' | 'ENRICH' | 'CLOSE';

    switch (delta.change_type) {
      case 'NEW': action = 'CREATE'; break;
      case 'ENRICHED': case 'REACTIVATED': action = 'ENRICH'; break;
      case 'EXPIRED': action = 'CLOSE'; break;
      default: continue;
    }

    if (action === 'CLOSE') {
      results.push({
        issue_type: 'Indicator',
        action: 'CLOSE',
        custom_fields: { 'Indicator-Key': delta.canonical_key },
        summary: `[IOC] ${delta.canonical_key} - Closed`,
        description: 'Indicator expired — no longer observed by any source.',
        priority: 'Lowest',
        labels: ['auto-closed', 'expired'],
        content_hash: delta.content_hash || '',
        comment: `Automatically closed: ${delta.triggers?.join(', ') || 'expired'}`,
      });
    } else if (record) {
      const jira = mapIocToJira(record, action);
      if (action === 'ENRICH' && delta.triggers && delta.triggers.length > 0) {
        jira.comment = `Enrichment triggers: ${delta.triggers.join(', ')}`;
      }
      results.push(jira);
    }
  }

  log.info(`Mapped ${results.length} TI records to Jira format`);
  return results;
}

/**
 * Write Jira import file.
 */
export function writeJiraImport(path: string, records: (JiraVulnRecord | JiraIocRecord)[]): void {
  const dir = dirname(path);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  writeFileSync(path, JSON.stringify(records, null, 2), 'utf-8');
  log.info(`Wrote ${records.length} Jira records to ${path}`);
}
