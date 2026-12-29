---
name: oss-copyleft-due-diligence
description: Conduct deterministic open-source copyleft and M&A technical due diligence audits using LicenseReady. Use when evaluating repositories, SBOMs (CycloneDX/SPDX), or dependency manifests for AGPL, GPL, SSPL, LGPL, or unlicensed deal blockers.
---

# Open-Source Copyleft & M&A Technical Due Diligence

## Workflow

1. **Verify Knowledge Base:** Run `python -m licenseready catalog verify` to confirm SPDX catalog integrity and SHA-256 checksum.
2. **Run Deterministic Scan:** Execute `python -m licenseready scan --path <repo> --output-dir reports` (or invoke the MCP tool `scan_licenses_and_assets`).
3. **Triage Strong Copyleft & Unlicensed Blockers:**
   - `AGPL-3.0` / `SSPL-1.0`: Network-use copyleft blockers for SaaS products. Replace with vetted permissive alternatives or procure commercial dual licenses.
   - `GPL-2.0` / `GPL-3.0`: Verify static/dynamic linking and distribution model.
   - `UNKNOWN` / `UNLICENSED`: Confirm upstream copyright grant before closing.
4. **Apply Audited Legal Counsel Waivers:** Record approved time-bound waivers in `exceptions.yaml` with `approver`, `ticket`, `reason`, and `expires_on` (`YYYY-MM-DD`).
5. **Deliver Evidence Pack:** Provide the generated CycloneDX 1.6 LBOM, 4-sheet `.xlsx` workbook, Markdown CFO/GC Board Brief, and SHA-256 tamper-evident manifest to M&A counsel.
