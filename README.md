# ESIT — Vulnerability & Threat Intelligence Feeds

> GitHub-to-Jira Threat & Vulnerability Feeds — aggregates, normalizes, and publishes import-ready artifacts from free, authoritative intelligence sources.

> 📄 **Technical Design Document:** The full design (v0.1) is in [`docs/DESIGN.md`](docs/DESIGN.md) — architecture, data sources, normalization rules, scheduling, Jira integration, risks, and decision register.

## Overview

ESIT is a **stateless**, **CI-driven** platform that:

1. **Fetches** vulnerability (VM) and threat (TI) intelligence from ~15 free sources.
2. **Normalizes** records into canonical data models with deterministic keys.
3. **Merges** multi-source data with provenance and precedence rules.
4. **Diffs** against the previous snapshot to classify changes (NEW / ENRICHED / EXPIRED).
5. **Emits** versioned, import-ready artifacts (`out/`) consumable by a Jira connector.

No database, no long-running server — executes on scheduled CI runners with git history as the audit trail.

## Pipelines

| Pipeline | Focus | Schedule | Command |
|----------|-------|----------|---------|
| **VM** | CVE-centric vulnerabilities | Every 4 hours | `npm run vm` |
| **TI** | Indicator-centric threats (IOCs) | 3× daily | `npm run ti` |

## Repository Structure

```
esit-vuln-threat-intel/
├── .github/workflows/        vm-pipeline · ti-pipeline · ci
├── config/sources.yml        per-source configuration
├── schema/                   cve.json · ioc.json · delta.json (versioned contracts)
├── src/
│   ├── sources/{vm,ti}/      fetch + normalize adapters
│   ├── merge/                cve-merge · ioc-merge
│   ├── diff/                 change-detector
│   ├── emit/                 ndjson · jira-mapper · blocklist
│   └── pipelines/            run-vm · run-ti
├── data/                     snapshots (committed); raw/ (gitignored)
└── out/                      published artifacts (versioned contract)
```

## Quick Start

```bash
# Install dependencies
npm ci

# Run the VM pipeline
npm run vm

# Run the TI pipeline
npm run ti
```

## Output Contract

After each run, consumers find:

- `out/vulns/delta-latest.json` — VM changes since last run
- `out/iocs/delta-latest.json` — TI changes since last run
- `out/jira/vulns-import.json` — Jira-shaped VM records
- `out/jira/iocs-import.json` — Jira-shaped TI records
- `out/_meta/run.json` — pipeline health and per-source status

## Environment Variables (Optional)

Keys are optional — their absence degrades coverage, not availability.

| Variable | Source | Effect |
|----------|--------|--------|
| `NVD_API_KEY` | NVD | Higher rate limits |
| `VULNCHECK_API_TOKEN` | VulnCheck | Enables VulnCheck KEV |
| `GITHUB_TOKEN` | GitHub | Enables GHSA GraphQL |
| `GREYNOISE_API_KEY` | GreyNoise | Enables GreyNoise enrichment |
| `OTX_API_KEY` | AlienVault OTX | Enables OTX indicators |
| `ABUSECH_AUTH_KEY` | abuse.ch | Enables ThreatFox/URLhaus/MalwareBazaar |

## Design Tenets

1. **Canonical first** — deterministic normalization for correct dedup
2. **Provenance preserved** — no source data discarded on merge
3. **Stateless & reproducible** — CI runtime, git-committed snapshots
4. **Contract, not coupling** — consumers bind to `out/` schema
5. **Graceful degradation** — failed sources skipped, not fatal
6. **Free-tier baseline** — runs with zero credentials

## Licence

Internal / Proprietary. See `_meta/LICENSING.md` for per-source licence terms.
