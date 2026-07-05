/**
 * ESIT Canonical CVE Record Schema
 * Version: 0.1.0
 *
 * Normalized, multi-source vulnerability record keyed on CVE-ID or native advisory ID.
 * This is the versioned contract for the VM pipeline output.
 */

import { z } from 'zod';

// --- Sub-schemas ---

export const CvssEntrySchema = z.object({
  version: z.enum(['2.0', '3.0', '3.1', '4.0']),
  vector: z.string(),
  score: z.number().min(0).max(10),
  source: z.string(),
  type: z.enum(['primary', 'secondary']).optional(),
});

export const CweEntrySchema = z.object({
  id: z.string().regex(/^CWE-\d+$/),
  name: z.string().optional(),
  source: z.string(),
});

export const AffectedVersionSchema = z.object({
  version: z.string().optional(),
  status: z.enum(['affected', 'unaffected', 'unknown']).optional(),
  lessThan: z.string().optional(),
  lessThanOrEqual: z.string().optional(),
  versionType: z.string().optional(),
});

export const AffectedProductSchema = z.object({
  vendor: z.string().optional(),
  product: z.string().optional(),
  cpe: z.string().optional(),
  versions: z.array(AffectedVersionSchema).optional(),
  source: z.string(),
});

export const ReferenceSchema = z.object({
  url: z.string().url(),
  tags: z.array(z.string()).optional(),
  source: z.string(),
});

export const SourceProvenanceSchema = z.object({
  name: z.string(),
  layer: z.enum(['identity', 'enrichment', 'signal']),
  fetched_at: z.string().datetime(),
  record_updated: z.string().datetime().optional(),
});

export const EpssSchema = z.object({
  score: z.number().min(0).max(1),
  percentile: z.number().min(0).max(1),
  date: z.string(),
});

// --- Main CVE Record Schema ---

export const CveRecordSchema = z.object({
  id: z.string().regex(/^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-.+|EUVD-.+)$/),
  canonical_key: z.string(),
  aliases: z.array(z.string()).optional(),
  title: z.string(),
  description: z.string().optional(),
  state: z.enum(['PUBLISHED', 'REJECTED', 'RESERVED', 'WITHDRAWN']).optional(),
  cvss: z.array(CvssEntrySchema).optional(),
  cvss_primary: CvssEntrySchema.optional(),
  severity: z.enum(['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  cwe: z.array(CweEntrySchema).optional(),
  affected_products: z.array(AffectedProductSchema).optional(),
  references: z.array(ReferenceSchema).optional(),
  known_exploited: z.boolean().optional(),
  kev_sources: z.array(z.string()).optional(),
  kev_due_date: z.string().optional(),
  kev_date_added: z.string().optional(),
  epss: EpssSchema.optional(),
  sources: z.array(SourceProvenanceSchema),
  date_published: z.string().datetime().optional(),
  date_updated: z.string().datetime().optional(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
  content_hash: z.string().optional(),
});

// --- Type exports ---

export type CvssEntry = z.infer<typeof CvssEntrySchema>;
export type CweEntry = z.infer<typeof CweEntrySchema>;
export type AffectedProduct = z.infer<typeof AffectedProductSchema>;
export type Reference = z.infer<typeof ReferenceSchema>;
export type SourceProvenance = z.infer<typeof SourceProvenanceSchema>;
export type EpssData = z.infer<typeof EpssSchema>;
export type CveRecord = z.infer<typeof CveRecordSchema>;

// --- Severity band mapping ---

export function scoreToBand(score: number | undefined): CveRecord['severity'] {
  if (score === undefined || score === null) return undefined;
  if (score === 0) return 'NONE';
  if (score < 4.0) return 'LOW';
  if (score < 7.0) return 'MEDIUM';
  if (score < 9.0) return 'HIGH';
  return 'CRITICAL';
}
