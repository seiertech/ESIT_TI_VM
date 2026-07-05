# ESIT Source Licensing & Attribution

This document records the licence terms and attribution requirements for each data
source consumed by the ESIT aggregation platform. It forms part of the output contract.

## Decision Required

| Source | Licence | Commercial Use | Decision |
|--------|---------|----------------|----------|
| Spamhaus DROP/EDROP | Non-commercial | **Prohibited** without agreement | TDA decision pending — disabled by default |

## Attribution Required (must appear in outputs)

| Source | Licence | Requirement |
|--------|---------|-------------|
| GitHub Advisory (GHSA) | CC-BY 4.0 | Attribution to GitHub |
| MITRE ATT&CK | Open (Apache 2.0) | Attribution to MITRE |

## Free / Public Sources (no restrictions)

| Source | Licence | Notes |
|--------|---------|-------|
| MITRE cvelistV5 | Public | CVE Program official data |
| CISA Vulnrichment | Public | US Government work |
| NVD | Public | US Government work |
| CISA KEV | Public | US Government work |
| EPSS (FIRST) | Open | FIRST.org |
| OSV.dev | Open (CC-BY 4.0) | Google/community |

## Community / Feed-Terms Sources

| Source | Licence | Notes |
|--------|---------|-------|
| Red Hat Security Data | Open | Red Hat terms |
| VulnCheck KEV | Community terms | Free token required |
| abuse.ch (ThreatFox/URLhaus/MalwareBazaar/Feodo) | Feed terms | Non-commercial research; commercial redistribution restrictions |
| OpenPhish (community) | Community | Non-commercial community feed |
| GreyNoise (community) | Community terms | Free API key, rate-limited |
| AlienVault OTX | Community terms | Free API key |

## Notes

- Commercial use of abuse.ch data requires review of their specific feed terms
- Spamhaus DROP/EDROP lists are explicitly non-commercial; inclusion requires
  a formal Spamhaus licence or TDA decision to exclude
- All sources are consumed for internal threat intelligence purposes
- Redistribution of raw source data is not performed; only normalized derivatives
  are published in the output contract

---

*Last updated: 2026-07-03*
*Review required: Annually or when new sources are added*
