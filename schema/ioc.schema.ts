/**
 * ESIT Canonical IOC Record Schema
 * Version: 0.1.0
 *
 * Normalized, multi-source threat indicator record keyed on type:value.
 * This is the versioned contract for the TI pipeline output.
 */

import { z } from 'zod';

// --- Sub-schemas ---

export const IocTypeSchema = z.enum([
  'ipv4', 'ipv6', 'cidr', 'domain', 'url',
  'md5', 'sha1', 'sha256', 'sha512', 'ssdeep', 'tlsh',
  'email', 'ip:port',
]);

export const HashTypeSchema = z.enum(['md5', 'sha1', 'sha256', 'sha512', 'ssdeep', 'tlsh']);

export const StatusSchema = z.enum(['confirmed', 'suspected', 'potential']);

export const TlpSchema = z.enum([
  'TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED',
]);

export const RelatedHashSchema = z.object({
  type: HashTypeSchema,
  value: z.string(),
});

export const AttackTechniqueSchema = z.object({
  id: z.string().regex(/^T\d{4}(\.\d{3})?$/),
  name: z.string().optional(),
  tactic: z.string().optional(),
});

export const TiSourceProvenanceSchema = z.object({
  name: z.string(),
  layer: z.enum(['ioc', 'enrichment', 'ttp-context']),
  fetched_at: z.string().datetime(),
  source_ref: z.string().optional(),
});

export const GreynoiseEnrichmentSchema = z.object({
  classification: z.enum(['benign', 'malicious', 'unknown']).optional(),
  noise: z.boolean().optional(),
  riot: z.boolean().optional(),
  name: z.string().optional(),
  last_seen: z.string().optional(),
});

// --- Main IOC Record Schema ---

export const IocRecordSchema = z.object({
  id: z.string(),
  canonical_key: z.string(),
  type: IocTypeSchema,
  value: z.string(),
  display_value: z.string().optional(),
  hash_type: HashTypeSchema.optional(),
  related_hashes: z.array(RelatedHashSchema).optional(),
  status: StatusSchema,
  confidence: z.number().min(0).max(100).optional(),
  tlp: TlpSchema.optional(),
  malware_families: z.array(z.string()).optional(),
  attack_techniques: z.array(AttackTechniqueSchema).optional(),
  tags: z.array(z.string()).optional(),
  registrable_domain: z.string().optional(),
  first_seen: z.string().datetime().optional(),
  last_seen: z.string().datetime().optional(),
  expires_at: z.string().datetime().optional(),
  sources: z.array(TiSourceProvenanceSchema),
  greynoise: GreynoiseEnrichmentSchema.optional(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
  content_hash: z.string().optional(),
});

// --- Type exports ---

export type IocType = z.infer<typeof IocTypeSchema>;
export type HashType = z.infer<typeof HashTypeSchema>;
export type IocStatus = z.infer<typeof StatusSchema>;
export type RelatedHash = z.infer<typeof RelatedHashSchema>;
export type AttackTechnique = z.infer<typeof AttackTechniqueSchema>;
export type TiSourceProvenance = z.infer<typeof TiSourceProvenanceSchema>;
export type GreynoiseEnrichment = z.infer<typeof GreynoiseEnrichmentSchema>;
export type IocRecord = z.infer<typeof IocRecordSchema>;
