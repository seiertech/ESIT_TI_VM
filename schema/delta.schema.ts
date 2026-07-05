/**
 * ESIT Delta Record Schema
 * Version: 0.1.0
 *
 * Change classification emitted by the diff stage.
 * Each record represents what happened to one canonical key between runs.
 */

import { z } from 'zod';
import { CveRecordSchema } from './cve.schema.js';
import { IocRecordSchema } from './ioc.schema.js';

// --- Change types ---

export const ChangeTypeSchema = z.enum([
  'NEW',
  'ENRICHED',
  'UNCHANGED',
  'EXPIRED',
  'REACTIVATED',
]);

export const PipelineSchema = z.enum(['vm', 'ti']);

// --- Field-level change ---

export const FieldChangeSchema = z.object({
  field: z.string(),
  action: z.enum(['added', 'removed', 'modified']),
  before: z.unknown().optional(),
  after: z.unknown().optional(),
});

// --- Main Delta Record Schema ---

export const DeltaRecordSchema = z.object({
  canonical_key: z.string(),
  change_type: ChangeTypeSchema,
  pipeline: PipelineSchema,
  run_id: z.string(),
  timestamp: z.string().datetime(),
  changed_fields: z.array(FieldChangeSchema).optional(),
  triggers: z.array(z.string()).optional(),
  record: z.union([CveRecordSchema, IocRecordSchema]).optional(),
  content_hash: z.string().optional(),
  previous_content_hash: z.string().optional(),
});

// --- Type exports ---

export type ChangeType = z.infer<typeof ChangeTypeSchema>;
export type Pipeline = z.infer<typeof PipelineSchema>;
export type FieldChange = z.infer<typeof FieldChangeSchema>;
export type DeltaRecord = z.infer<typeof DeltaRecordSchema>;

// --- Trigger constants ---

export const VM_TRIGGERS = {
  ADDED_TO_KEV: 'added_to_kev',
  REMOVED_FROM_KEV: 'removed_from_kev',
  CVSS_CHANGED: 'cvss_changed',
  SEVERITY_CHANGED: 'severity_changed',
  EPSS_THRESHOLD_CROSSED: 'epss_threshold_crossed',
  NEW_AFFECTED_PRODUCTS: 'new_affected_products',
  NEW_REFERENCES: 'new_references',
  NEW_ALIAS: 'new_alias',
  STATE_CHANGED: 'state_changed',
  KEV_DUE_DATE_SET: 'kev_due_date_set',
} as const;

export const TI_TRIGGERS = {
  NEW_SOURCE: 'new_source',
  CONFIDENCE_UP: 'confidence_up',
  CONFIDENCE_DOWN: 'confidence_down',
  STATUS_ESCALATED: 'status_escalated',
  STATUS_DEESCALATED: 'status_deescalated',
  LAST_SEEN_REFRESH: 'last_seen_refresh',
  NEW_MALWARE_FAMILY: 'new_malware_family',
  NEW_ATTACK_TECHNIQUE: 'new_attack_technique',
  NEW_RELATED_HASH: 'new_related_hash',
  EXPIRED: 'expired',
  REACTIVATED: 'reactivated',
} as const;
