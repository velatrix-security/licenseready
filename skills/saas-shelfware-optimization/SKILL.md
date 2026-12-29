---
name: saas-shelfware-optimization
description: Identify SaaS inactive seat waste (> 60 days), overlapping tool categories, and approaching auto-renewal notice windows using LicenseReady.
---

# SaaS Shelfware & Renewal Optimization

## Workflow

1. **Prepare SaaS/ITAM Manifest:** Export seat utilization (CSV or JSON) with columns `vendor`, `application_name`, `category`, `purchased_seats`, `active_seats`, `inactive_seats_gt_60d`, `unit_annual_cost_usd`, `days_to_renewal`, and `auto_renewal_notice_days`.
2. **Run Analysis:** Execute `python -m licenseready scan --path . --saas-manifest <file.csv> --output-dir reports`.
3. **Prioritize Action Windows:**
   - **Immediate:** Applications inside `AUTO_RENEWAL_NOTICE_WINDOW` where non-renewal or seat-reduction notice must be submitted immediately.
   - **High ROI:** Applications with `inactive_seats_gt_60d > 0` and utilization below 75%.
   - **Consolidation:** Duplicate tools in the same `category` (e.g., multiple Video Conferencing or Project Management suites).
4. **Track Savings:** Compare quarterly snapshots using `python -m licenseready diff --baseline <old.json> --current <new.json>`.
