# LicenseReady Business Case

## 1. Executive Problem Statement

Enterprises face three compounding software licensing risks that directly impact EBITDA, M&A valuations, and unbudgeted audit settlements:

1. **Open-Source Copyleft M&A Deal Blockers:** Strong copyleft dependencies (AGPL-3.0, GPL-3.0, SSPL-1.0) or unlicensed components discovered during buyer technical due diligence routinely delay closings, trigger purchase-price escrows, or force emergency rewrites.
2. **Commercial Vendor Audit Exposure:**
   - **Oracle Java SE Universal Subscription:** Employee-metric licensing applies to total enterprise headcount (typically \$6.75-\$15.00 per employee per month), turning a single Oracle JDK container into a \$144,000-\$360,000+ annual liability for a 1,000-2,000 employee company.
   - **Broadcom/VMware:** Transition to subscription bundles with 16-core per CPU minimums introduces 2x-4x renewal increases.
   - **Microsoft SQL/Windows:** Passive failover and core-count drift trigger unbudgeted Enterprise Agreement true-ups.
3. **SaaS Shelfware and Auto-Renewal Waste:** Industry ITAM benchmarks show 20%-35% of paid SaaS seats remain inactive for more than 60 days, compounded by overlapping point tools and missed auto-renewal notice windows.

## 2. Quantified Value Model (Example 1,200-Employee Enterprise)

| Value Lever | Typical Annual Exposure / Waste | LicenseReady Remediation Cost | Year-1 Net Impact |
| --- | --- | --- | --- |
| Oracle Java SE to OpenJDK Migration | \$172,800 / year | \$25,000 (one-time) | \$147,800 net savings (591% ROI) |
| SaaS Seat Reclamation (> 60d inactive) | \$250,000 - \$450,000 / year | Internal ITAM workflow | \$250,000+ recurring savings |
| M&A Copyleft Pre-Closing Remediation | Deal delay / escrow risk | Shift-left CI gating | Clean Evidence Pack at closing |

## 3. Target Stakeholders

- **CFO & Procurement:** Quantified annual exposure, renewal calendar prioritization, and verifiable SaaS savings.
- **General Counsel & M&A Deal Teams:** Deterministic SPDX compliance, audited waiver registers, and tamper-evident SHA-256 Evidence Packs.
- **CTO / Platform Engineering:** Actionable OpenJDK migration playbooks, safe dry-run remediation, and GitHub Actions SARIF gating.
