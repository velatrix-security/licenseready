---
name: oracle-java-audit-defense
description: Detect Oracle Java SE Universal Subscription employee-metric audit exposure and execute zero-liability migration to OpenJDK (Amazon Corretto or Eclipse Temurin) using LicenseReady.
---

# Oracle Java SE Audit Defense & OpenJDK Migration

## Why This Matters
Oracle Java SE Universal Subscription licenses are calculated on total enterprise employee headcount (full-time, part-time, and contractors), even if Oracle JDK is installed on a single build container or workstation.

## Workflow

1. **Discover Oracle JDK Indicators:** Run `python -m licenseready scan --path <repo> --employee-count <headcount> --output-dir reports`.
2. **Quantify Annual Liability & ROI:** Review `oracle_java_exposure_usd`, `openjdk_migration_cost_usd`, and `openjdk_roi_pct` in the CFO/GC Audit Summary.
3. **Dry-Run Safe Remediation:** Run `python -m licenseready remediate --path <repo>` to inspect proposed Dockerfile replacements (`amazoncorretto:21-alpine`) without modifying files.
4. **Approved Execution with Rollback:** Run `python -m licenseready remediate --path <repo> --apply --approver <email> --ticket <CHG-ID>`. LicenseReady backs up all modified files and writes `rollback-manifest.json`.
5. **Archive Audit Defense Evidence:** Re-scan after migration and preserve the timestamped SHA-256 manifest as proof of Oracle binary removal.
