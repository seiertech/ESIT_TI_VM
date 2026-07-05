# ESIT — Vulnerability & Threat Intelligence Feeds
## GitHub-to-Jira Threat & Vulnerability Feeds
### Technical Design Document

| | |
|---|---|
| **Project** | ESIT — GitHub-to-Jira Threat & Vulnerability Feeds |
| **Repository (proposed)** | `esit-vuln-threat-intel` |
| **Document status** | DRAFT — for review |
| **Version** | 0.1 |
| **Date** | 2026-07-03 |
| **Audience** | Technical Design Authority (TDA), Department Architects |
| **Classification** | Internal |
| **Review outcome** | ☐ Approved ☐ Approved with actions ☐ Rejected |

---

## 1. Executive summary

This document proposes **ESIT — GitHub-to-Jira Threat & Vulnerability Feeds**, a **standalone, self-contained repository** that aggregates **vulnerability (VM)** and **threat (TI)** intelligence from a curated set of free, authoritative sources, normalizes it into two canonical data models, and publishes **versioned, import-ready artifacts** that a downstream connector ingests into Jira.

The platform is **stateless** (no database, no long-running server): it executes on scheduled CI runners, and its committed output directory is a **stable, versioned contract** that any git-based connector can consume. Beyond initial case creation, the design explicitly supports **enrichment and update of existing Jira cases** and **lifecycle closure** of stale indicators.

The proposal is driven by two structural shifts in the vulnerability ecosystem:
1. The primary national enrichment source (NVD) has moved to a risk-based, partial-enrichment model, leaving a growing backlog of un-enriched records.
2. Confirmed-exploitation catalogues based solely on CISA KEV cover only a small fraction of vulnerabilities with real-world exploitation evidence.

The design mitigates both by merging multiple identity, enrichment, and exploitation-signal sources into a single, provenance-preserving record.

---

## 2. Purpose & scope

### 2.1 In scope
- Aggregation of VM and TI data from external, free/low-friction sources.
- Deterministic normalization and canonicalization of records.
- Multi-source merge with provenance and precedence rules.
- Change detection (new / enriched / expired) between runs.
- Publication of import-ready artifacts (full, delta, and Jira-shaped).
- A defined ingestion method into Jira, including create, enrich, and close.

### 2.2 Out of scope
- The Jira-side connector implementation itself (owned by the consuming work project; this platform defines the contract it binds to).
- Commercial/paid intelligence feeds (deferred; architecture accommodates them).
- Analyst UI / dashboarding (the platform is a data producer, not a portal).
- Automated blocking/enforcement actions.

---

## 3. Background & problem statement

Traditional vulnerability workflows assume a single enrichment source provides severity and affected-product data for every identifier, and that a single exploitation catalogue is sufficient for prioritization. Both assumptions no longer hold:

- **Enrichment gap:** national-database enrichment is now partial and prioritized, so severity/product metadata cannot be assumed present for all records.
- **Exploitation coverage gap:** a single government catalogue omits the large majority of vulnerabilities with credible exploitation evidence.
- **Threat-intel fragmentation:** indicator feeds publish in inconsistent formats (mixed case hashes, defanged URLs, unlabeled hash types), causing duplication and ambiguity when ingested downstream.

The consequence for a Jira-based workflow is duplicate tickets, inconsistent prioritization, and un-actionable records. This platform addresses those problems at the **normalization and merge** layer, before data reaches Jira.

---

## 4. Design tenets

1. **Canonical first.** Every value is forced into one deterministic form so identical real-world entities always produce identical keys.
2. **Provenance preserved.** No source data is discarded on merge; conflicting values are retained with attribution.
3. **Stateless & reproducible.** Runtime is ephemeral CI; state lives in committed snapshots; git history is the audit trail.
4. **Contract, not coupling.** The output directory is a versioned public contract; consumers bind to the schema, never to internals.
5. **Graceful degradation.** A failed or unauthenticated source is skipped, not fatal.
6. **Free-tier baseline.** The platform runs with zero credentials; keys only unlock additional sources and rate limits.

---

## 5. Solution overview

```
 SOURCES (VM + TI)  ──►  AGGREGATION REPO (CI, stateless)  ──►  OUTPUT (git)  ──►  JIRA CONNECTOR
   ~15 free feeds         fetch → normalize → merge →              versioned        create / enrich /
                          diff → emit → snapshot                   contract          close (upsert)
```

**Two pipelines, one repository:**
- **VM pipeline** — CVE-centric, produces `vulns.*`.
- **TI pipeline** — indicator-centric, produces `iocs.*`.

They share plumbing (fetch, diff, emit, CI runtime) but have distinct schemas and lifecycles.

---

## 6. Architecture

### 6.1 Logical architecture

```
┌── EXTERNAL SOURCES ───────────────────────────────────────────────┐
│ VM: MITRE cvelistV5 · CISA Vulnrichment · NVD · Red Hat · CISA KEV │
│     · VulnCheck KEV · EPSS · OSV · GitHub Advisory (GHSA)          │
│ TI: abuse.ch (ThreatFox/URLhaus/MalwareBazaar/Feodo) · OpenPhish   │
│     · Spamhaus · GreyNoise · AlienVault OTX · MITRE ATT&CK         │
└───────────────────────────┬───────────────────────────────────────┘
                            │ git clone / HTTPS fetch (per-source cadence)
┌───────────────────────────▼───────────────────────────────────────┐
│ AGGREGATION REPOSITORY  (scheduled CI, stateless)                   │
│                                                                     │
│  1. FETCH       per-source adapters → data/raw/<source>/            │
│  2. NORMALIZE   canonicalize + classify (pure functions)            │
│  3. MERGE       VM key = CVE-ID | native-ID                         │
│                 TI key = type:value                                 │
│                 multi-source dedup + field precedence               │
│  4. DIFF        compare vs snapshot → new / enriched / expired      │
│  5. EMIT        out/ : full + delta + jira-shaped + blocklists      │
│  6. SNAPSHOT    persist new state + _meta/run.json (health)         │
└───────────────────────────┬───────────────────────────────────────┘
                            │ git commit → out/  (STABLE CONTRACT)
┌───────────────────────────▼───────────────────────────────────────┐
│ CONSUMING WORK PROJECT — Jira connector                             │
│  reads out/*/delta → upsert keyed on custom field                   │
│  CREATE (new) · ENRICH (changed) · CLOSE (expired/remediated)       │
└─────────────────────────────────────────────────────────────────────┘
```

### 6.2 Runtime & deployment
- **Execution:** scheduled CI jobs (per-pipeline cron), no persistent infrastructure.
- **State:** `data/snapshot-*.json` committed to the repo; diffing is snapshot-vs-current.
- **Secrets:** injected as CI environment variables from the secret store; never committed.
- **Output:** committed to `out/` and consumable via submodule, sparse checkout, raw file fetch, or Jira importer.

### 6.3 Repository structure
```
esit-vuln-threat-intel/
├── .github/workflows/          vm-pipeline · ti-pipeline · ci
├── config/sources.yml          per-source: url, format, cadence, auth, licence, layer, precedence
├── schema/                     cve.json · ioc.json · delta.json  (versioned contracts)
├── src/
│   ├── sources/{vm,ti}/        fetch + normalize adapters
│   ├── merge/                  cve-merge · ioc-merge
│   ├── diff/                   change-detector
│   ├── emit/                   ndjson · jira-mapper · blocklist
│   └── pipelines/              run-vm · run-ti
├── data/                       raw/ · snapshot-vm.json · snapshot-ti.json
└── out/                        vulns.* · iocs.* · jira/* · _meta/*
```

---

## 7. Data sources

### 7.1 Vulnerability (VM)
| Source | Layer | Format | Auth | Licence |
|---|---|---|---|---|
| MITRE cvelistV5 | Identity (base) | CVE JSON 5.x (git) | none | Public |
| CISA Vulnrichment | Enrichment | CVE JSON 5.x ADP (git) | none | Public |
| NVD | Enrichment | JSON 2.0 API | optional key (rate limit) | Public |
| Red Hat Security Data | Enrichment | JSON API | none | Open |
| CISA KEV | Signal | JSON/CSV | none | Public |
| VulnCheck KEV | Signal | API | free community token | Community terms |
| EPSS (FIRST) | Signal | CSV | none | Open |
| OSV.dev | Identity (OSS) | JSON API | none | Open |
| GitHub Advisory (GHSA) | Identity (OSS) | GraphQL | token (free) | CC-BY 4.0 (attribution) |

### 7.2 Threat (TI)
| Source | Layer | Format | Auth | Licence |
|---|---|---|---|---|
| abuse.ch ThreatFox | IOC | API | free Auth-Key | Feed terms |
| abuse.ch URLhaus | IOC (URLs) | API/CSV | free Auth-Key | Feed terms |
| abuse.ch MalwareBazaar | IOC (hashes) | API | free Auth-Key | Feed terms |
| abuse.ch Feodo Tracker | IOC (C2 IP) | list | none | Feed terms |
| OpenPhish (community) | IOC (URLs) | feed | none | Community |
| Spamhaus DROP/EDROP | IOC (netblocks) | list | none | **Non-commercial** |
| GreyNoise (community) | Enrichment | API | free key | Community terms |
| AlienVault OTX | IOC + context | API | free key | Community terms |
| MITRE ATT&CK | TTP context | STIX (git) | none | Open (attribution) |

> **Note for reviewers:** Spamhaus imposes **non-commercial** terms — a formal decision is required on its inclusion in a commercial context (see §12 / §13).

---

## 8. Data model & normalization

Normalization performs two functions: **canonicalize** (one deterministic value form) and **classify** (self-describing type/context). Canonicalization is the precondition for correct dedup and for Jira upsert landing on the right existing case.

### 8.1 Indicator (IOC) canonicalization
- **File hashes:** infer algorithm by length (MD5=32, SHA-1=40, SHA-256=64, SHA-512=128 hex), lowercase, validate hex; fuzzy hashes (ssdeep/tlsh) flagged and left intact. **SHA-256 is the canonical artifact identity**; MD5/SHA-1 retained as `related_hashes[]` so one artifact = one record.
- **IP addresses:** canonical IPv4 (strip leading zeros); IPv6 compressed and lowercased; CIDR handled as a distinct type.
- **Domains:** lowercase, strip trailing dot / wildcard prefix, IDN → punycode; registrable domain (eTLD+1) recorded for grouping.
- **URLs:** refang, then lowercase scheme/host, remove default ports, normalize encoding.
- **Defang/refang:** stored **refanged** (actionable) but a **defanged `display_value`** is emitted for safe rendering in Jira.
- **Status axis:** `confirmed` / `suspected` / `potential` distinguishes proven-malicious from suspicious infrastructure (covers "potential" domains/IPs such as scanners, hijacked netblocks, and newly-observed infrastructure).

### 8.2 CVE canonicalization
- **Identifier:** uppercased CVE ID validated against `CVE-YYYY-NNNN+`; non-CVE advisories (GHSA/OSV/EUVD) keep native IDs with `aliases[]` so cross-references collapse to one record.
- **CVSS:** store vector + score + **version** per source; retain all scores; select `cvss_primary` by precedence (highest version, then source order).
- **Severity band:** map canonical score to None/Low/Medium/High/Critical for consistent priority.
- **Signals:** `known_exploited` with `kev_sources[]` (who confirms), `kev_due_date`, `epss{score,percentile}`.

### 8.3 Merge & precedence
- **VM:** MITRE base record; enrichment overlays applied by precedence (Vulnrichment > CNA > NVD > Red Hat, tunable per field); signals attached as flags.
- **TI:** dedup on `type:value`; multiple feeds for one indicator collapse to a single record with `sources[]`; confidence is source-weighted; enrichment (GreyNoise/OTX/ATT&CK) layered on.

---

## 9. Scheduling & automation

### 9.1 How the pipelines run (no manual trigger, no server)

Both pipelines are executed automatically by **GitHub Actions scheduled workflows** (cron). No human triggers the run; no server is kept alive between runs. GitHub's infrastructure:
1. Wakes at the scheduled time.
2. Provisions a disposable runner (Ubuntu VM).
3. Executes the pipeline entrypoint (`npm run vm` or `npm run ti`).
4. Commits updated output (`out/`, snapshots) back to the repository.
5. Tears down. Nothing running until the next scheduled time.

This is **zero-infrastructure automation** — no functions to build, no containers to keep warm, no scheduler to manage. The schedule is defined in a single YAML file per pipeline (`.github/workflows/vm-pipeline.yml` and `.github/workflows/ti-pipeline.yml`) **committed inside the repository itself**, so the automation configuration is version-controlled, auditable, and travels with the code. Changing the schedule is a one-line edit to the cron expression in the YAML file.

Additionally, a **manual dispatch** button in the GitHub UI allows ad-hoc runs outside the schedule (e.g. after adding a new source or API key, or in response to a breaking advisory).

### 9.2 Schedule

Both pipelines run on **fixed daily schedules** aligned to operational needs:

| Pipeline | Schedule | Cron (UTC) | Rationale |
|---|---|---|---|
| **TI** (threat intel / IOCs) | 3× daily: morning, lunch, afternoon | 07:00, 12:00, 16:00 | IOCs need timely updates but full hourly is excessive for Jira volume |
| **VM** (vulnerabilities) | Every 4 hours | 03:00, 07:00, 11:00, 15:00, 19:00, 23:00 | CVEs, KEV additions, and EPSS shifts can arrive at any time; 4-hourly ensures nothing sits stale for a working day |

In GitHub Actions cron syntax:
```yaml
# VM pipeline — every 4 hours
on:
  schedule:
    - cron: "0 3,7,11,15,19,23 * * *"
  workflow_dispatch: {}       # manual trigger (ad-hoc)

# TI pipeline — 3× daily (morning, lunch, afternoon)
on:
  schedule:
    - cron: "0 7 * * *"     # 07:00 UTC — morning
    - cron: "0 12 * * *"    # 12:00 UTC — lunch
    - cron: "0 16 * * *"    # 16:00 UTC — afternoon
  workflow_dispatch: {}
```

### 9.3 What happens at each run

```
GitHub wakes runner at scheduled time
  │
  ├── Checkout repo (including snapshots from the last run)
  ├── Install dependencies (npm ci)
  ├── Execute pipeline (npm run vm / npm run ti)
  │     │
  │     ├── For each enabled source in config/sources.yml:
  │     │     ├── API key available? → call adapter (HTTP fetch to source)
  │     │     └── No key?           → skip gracefully, log warning
  │     │
  │     ├── Normalize all fetched records (pure functions)
  │     ├── Merge contributions by key (CVE-ID or type:value)
  │     ├── Diff merged state vs last snapshot → classify NEW / ENRICHED / EXPIRED
  │     ├── Emit output: full + delta + jira-shaped artifacts → out/
  │     └── Write updated snapshot
  │
  ├── Commit out/ + snapshot to repo (if anything changed)
  ├── Push to main
  └── Runner destroyed — nothing running until next scheduled time
```

### 9.4 What the consuming project sees

After each run, the consuming work project (which pulls this repo) sees fresh artifacts in `out/`:
- `out/vulns/delta-latest.json` — what changed in VM since last run
- `out/iocs/delta-latest.json` — what changed in TI since last run
- `out/jira/*-import.json` — Jira-shaped records ready for the connector

The Jira connector in the work project can run on its own schedule (e.g. immediately after each ESIT run via a webhook, or on its own timer polling for changes).

### 9.5 Cost & limits

| Concern | Detail |
|---|---|
| **GitHub Actions free tier** | The repository is **private**. GitHub Free plan provides 2,000 minutes/month for private repos. Nine 5-minute runs/day (6 VM + 3 TI) = ~1,350 min/month — comfortably within the free allowance. No billing required. |
| **Runner spin-up latency** | ~10–30 seconds. Pipelines execute in 2–5 minutes depending on source response times. |
| **Schedule precision** | GitHub guarantees cron runs within a few minutes of the target time (not second-precise); acceptable for this use case. |
| **Weekends & holidays** | Cron runs every day including weekends. Sources still publish; IOCs don't pause for holidays. |

### 9.6 Alternative schedulers (if GitHub Actions is not permitted)

The pipeline entrypoints (`npm run vm`, `npm run ti`) are plain CLI commands. If ESIT corporate policy requires a different scheduler:
- **Self-hosted GitHub runner** — same YAML, runs on an internal machine.
- **Jenkins / Azure DevOps / GitLab CI** — create an equivalent timer-triggered job calling `npm run vm`.
- **OS-level cron** — `0 7,12,16 * * * cd /path/to/repo && npm run vm && git add out/ && git commit && git push`.

The fetch logic and adapters do not change; only the scheduling wrapper differs.

---

## 10. Pipeline stages (detail)

1. **Fetch** — git-native pull or HTTP fetch to `data/raw/`, per-source. Each adapter handles its own authentication and error recovery.
2. **Normalize** — pure functions map raw → canonical schema (see §8).
3. **Merge** — key + precedence + provenance.
4. **Diff** — compare against snapshot; classify each key (see §11.2).
5. **Emit** — write full, delta, Jira-shaped, and (TI) flat blocklists.
6. **Snapshot & health** — persist new state and `_meta/run.json` (per-source status/counts/timestamps).

---

## 11. Jira integration design

### 11.1 Ingestion method
**Delta-driven upsert via the Jira REST API**, keyed on a custom field:
- VM → `CVE-Key` custom field.
- TI → `Indicator-Key` custom field (`type:value`).

The connector reads `out/*/delta-latest.json` and, per record, resolves the key in Jira:
- **not found → CREATE**
- **found and content changed → ENRICH** (field patch + audit comment)
- **found and expired/remediated → TRANSITION closed**

**Idempotency** is enforced by a per-record `content_hash`; unchanged records are ignored to prevent comment/update noise. An initial bulk load may use `out/jira/*-import.json` via Jira's external importer; steady-state uses the delta API path. Two issue types (Vulnerability, Indicator) reflect the differing field sets and lifecycles.

### 11.2 Enrichment / update-existing-case logic
Change detection classifies each key as NEW / ENRICHED / UNCHANGED / EXPIRED / REACTIVATED, with `changed_fields[]` and before/after values.

**VM enrichment triggers:** added to KEV (raise priority, set due date, label); CVSS change (re-band priority); EPSS threshold crossing; new affected products/references; new alias.

**TI enrichment triggers:** new corroborating source (confidence up); `last_seen` refresh (reset expiry); status escalation (`potential → suspected → confirmed`); new malware family / ATT&CK technique; new related hash for the same artifact.

**Closure:** expired indicators transition to Resolved/Closed with an audit comment; reappearance re-opens (REACTIVATED). CVE auto-closure (e.g. withdrawn/rejected) is policy-driven and off by default.

### 11.3 Field mapping (summary)
| Canonical field | Jira target | Purpose |
|---|---|---|
| canonical key | custom field | dedup / upsert |
| type / hash_type | issue type / label | interpretability |
| severity / cvss_primary | priority | consistent triage |
| known_exploited + kev_sources | label / flag | urgency |
| malware / attack_techniques | labels / components | pivoting |
| sources[] | description table | provenance |
| display_value (defanged) | summary | safe rendering |
| expires_at | due date / auto-close | lifecycle |

---

## 12. Non-functional requirements

- **Security:** all credentials in CI secret store; no secrets in code or output; least-privilege tokens; TLP field respected in output handling.
- **Scalability:** high-volume TI feeds (hundreds of thousands of records) managed via configurable caps / rolling windows / confidence thresholds; NDJSON streaming output.
- **Reliability:** per-source isolation; a failed source degrades output, not the run; health surfaced in `_meta/run.json`.
- **Auditability:** every run committed; git history is a per-field change log independent of Jira.
- **Maintainability:** source adapters are isolated pure functions; adding a source is additive (new adapter + config entry).
- **Portability:** output contract is tool-agnostic; consumable by any git connector.

---

## 13. Dependencies, assumptions & constraints

- **Assumes** CI runner with outbound HTTPS and git access to public source repositories.
- **Assumes** the consuming project owns and operates the Jira connector and holds Jira credentials.
- **Constraint:** licence terms vary by source; commercial-context use of non-commercial feeds (Spamhaus) requires explicit ratification.
- **Constraint:** several sources require free registration/keys; absence degrades coverage but not availability.

---

## 14. Risks & mitigations

| # | Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|---|
| R1 | Non-commercial licence (Spamhaus) used in commercial context | Legal | Med | TDA decision to include/exclude; per-source licence recorded in `_meta/LICENSING.md` |
| R2 | Upstream source format change | Pipeline break | Med | Per-source adapter isolation; schema validation; health checks |
| R3 | High-volume TI feeds bloat repo / Jira | Performance | Med | Volume caps, rolling window, confidence thresholds |
| R4 | Duplicate Jira cases from imperfect normalization | Data quality | Low | Deterministic canonical keys; content-hash idempotency; test coverage on normalizers |
| R5 | API key leakage | Security | Low | Secret store only; no secrets in output; scanning in CI |
| R6 | Source outage | Coverage gap | Med | Multi-source redundancy; graceful degradation; last-good snapshot retained |
| R7 | Stale indicators accumulate in Jira | Analyst noise | Med | Expiry + auto-close loop |

---

## 15. Alternatives considered

1. **Direct source-to-Jira integration (no aggregation layer).** Rejected — no normalization/dedup; duplicate and ambiguous tickets; tight coupling to each source.
2. **Database-backed always-on service.** Rejected for v1 — operational overhead disproportionate to a batch aggregation need; stateless CI + git snapshots meets requirements with lower cost and built-in audit.
3. **Single-source model (CISA KEV only).** Rejected — insufficient exploitation coverage and no enrichment resilience.
4. **Bulk CSV import to Jira only.** Rejected as the steady-state method — cannot update/enrich existing cases; retained only for initial load.

---

## 16. Decision register

| ID | Decision | Status |
|---|---|---|
| D1 | SHA-256 is the canonical artifact identity; MD5/SHA-1 retained as related hashes | Proposed |
| D2 | Store indicators refanged; render defanged (`display_value`) in Jira | Proposed |
| D3 | Domains/IPs carry a status axis (confirmed/suspected/potential) | Proposed |
| D4 | Jira ingestion = delta-driven REST upsert on a custom key field | Proposed |
| D5 | Two Jira issue types: Vulnerability and Indicator | Proposed |
| D6 | Stateless CI runtime; git snapshots for state and audit | Proposed |
| D7 | Free-tier source baseline; keys optional and additive | Proposed |
| D8 | Multi-source merge with provenance preserved | Proposed |

---

## 17. Open questions for the TDA

1. Approve or exclude non-commercial feeds (Spamhaus) for the intended usage context.
2. Confirm Jira model: two issue types vs two projects; custom-field naming standards.
3. Confirm ownership boundary of the Jira connector (this platform vs consuming project).
4. Confirm secret-management standard for CI credentials.
5. Confirm TI volume policy (full vs rolling window vs confidence threshold).
6. Confirm whether "potential" infrastructure sources (NRD / CT logs / DGA) are in v1 or deferred.
7. Confirm CVE auto-closure policy (withdrawn/removed-from-KEV).

---

## 18. Indicative phasing

- **Phase 1 — Foundation:** schemas, `sources.yml`, VM pipeline (keyless sources), output contract, snapshot/diff.
- **Phase 2 — TI pipeline:** IOC normalization, abuse.ch/OTX/GreyNoise, blocklist output.
- **Phase 3 — Jira integration:** delta contract, create/enrich/close connector alignment.
- **Phase 4 — Enrichment sources & hardening:** VulnCheck KEV, GHSA/OSV, volume controls, "potential" infra sources.

---

## Appendix A — Glossary
- **VM** — Vulnerability Management (CVE-centric data).
- **TI** — Threat Intelligence (indicator-centric data).
- **IOC** — Indicator of Compromise (IP, domain, URL, file hash, email).
- **CVE** — Common Vulnerabilities and Exposures identifier.
- **KEV** — Known Exploited Vulnerabilities catalogue.
- **EPSS** — Exploit Prediction Scoring System.
- **CVSS** — Common Vulnerability Scoring System.
- **TLP** — Traffic Light Protocol (sharing restriction).
- **Upsert** — create-if-absent, update-if-present.
- **Delta** — the set of changes since the previous run.
