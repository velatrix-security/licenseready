"""Vendor audit exposure, M&A deal-risk scoring, OpenJDK migration ROI, and 4-wave remediation roadmap."""

from __future__ import annotations

from typing import List

from licenseready.models import AssessmentReport, RemediationWave, RiskAndRoiSummary


def compute_risk_and_roi(report: AssessmentReport) -> RiskAndRoiSummary:
    """Compute executive financial exposure, M&A deal-risk score, ROI, and 4-wave roadmap."""
    oss = report.license_findings
    comm = report.commercial_findings
    saas = report.saas_findings

    strong_copyleft = [f for f in oss if f.license_category == "STRONG_COPYLEFT"]
    weak_copyleft = [f for f in oss if f.license_category == "WEAK_COPYLEFT"]
    permissive = [f for f in oss if f.license_category == "PERMISSIVE"]
    unknown = [f for f in oss if f.license_category == "UNKNOWN"]

    active_ma_blockers = [f for f in oss if f.ma_blocker and not f.waived]
    waived_count = sum(1 for f in oss if f.waived) + sum(1 for f in comm if f.waived)
    expired_waivers = sum(
        1 for exc in report.exceptions_applied if exc.get("status") == "EXPIRED"
    )

    # Deduplicate Oracle Java exposure across files (Oracle Java SE Universal Subscription is org-wide)
    oracle_exposures = [
        f.estimated_annual_liability_usd
        for f in comm
        if f.rule_id == "COMM-ORACLE-JAVA-SE" and not f.waived
    ]
    oracle_java_exposure = max(oracle_exposures) if oracle_exposures else 0.0

    other_comm_by_rule = {}
    for f in comm:
        if f.rule_id == "COMM-ORACLE-JAVA-SE" or f.waived:
            continue
        prev = other_comm_by_rule.get(f.rule_id, 0.0)
        other_comm_by_rule[f.rule_id] = max(prev, f.estimated_annual_liability_usd)

    commercial_total = round(oracle_java_exposure + sum(other_comm_by_rule.values()), 2)

    # OpenJDK migration cost estimate: $18,000 base engineering + $3,500 per flagged Oracle file
    oracle_file_count = len(oracle_exposures)
    openjdk_migration_cost = (
        round(18000.0 + (oracle_file_count * 3500.0), 2) if oracle_file_count > 0 else 0.0
    )
    openjdk_net_savings = round(max(0.0, oracle_java_exposure - openjdk_migration_cost), 2)
    openjdk_roi_pct = (
        round((openjdk_net_savings / openjdk_migration_cost) * 100.0, 1)
        if openjdk_migration_cost > 0
        else 0.0
    )

    total_saas_spend = round(sum(s.total_annual_spend_usd for s in saas), 2)
    saas_waste = round(sum(s.estimated_annual_waste_usd for s in saas), 2)
    total_addressable = round(commercial_total + saas_waste, 2)

    # M&A Deal-Risk Score (0-100)
    score = 0
    score += min(45, len(active_ma_blockers) * 15)
    score += min(15, len([f for f in unknown if not f.waived]) * 5)
    score += min(10, len(weak_copyleft) * 2)
    if oracle_java_exposure > 0:
        score += 20
    if sum(other_comm_by_rule.values()) > 0:
        score += 10
    if expired_waivers > 0:
        score += min(10, expired_waivers * 5)
    score = min(100, score)

    if score >= 70:
        rating = "BLOCKED"
    elif score >= 45:
        rating = "AT_RISK"
    elif score >= 20:
        rating = "CONDITIONAL"
    else:
        rating = "READY"

    # Build 4-wave enterprise remediation roadmap
    urgent_saas = [s for s in saas if "AUTO_RENEWAL_NOTICE_WINDOW" in s.issue_types or s.severity == "CRITICAL"]
    other_saas = [s for s in saas if s not in urgent_saas and s.estimated_annual_waste_usd > 0]
    other_comm_findings = [f for f in comm if f.rule_id != "COMM-ORACLE-JAVA-SE" and not f.waived]

    waves: List[RemediationWave] = [
        RemediationWave(
            wave_number=1,
            name="Wave 1: M&A Copyleft Blockers & Urgent Renewal Freeze",
            timeframe="Immediate (Days 1-15)",
            focus="Eliminate AGPL/GPL/SSPL deal blockers and stop imminent SaaS auto-renewals.",
            owner="Legal Counsel, Application Engineering & Procurement",
            finding_count=len(active_ma_blockers) + len(urgent_saas),
            estimated_financial_impact_usd=round(sum(s.estimated_annual_waste_usd for s in urgent_saas), 2),
            actions=[
                f"Replace or dual-license {len(active_ma_blockers)} active strong-copyleft or unlicensed components.",
                f"Issue non-renewal or seat-reduction notices for {len(urgent_saas)} SaaS contracts inside notice windows.",
                "Record time-bound Legal Counsel waivers in exceptions.yaml for any deferred components.",
            ],
        ),
        RemediationWave(
            wave_number=2,
            name="Wave 2: Oracle Java SE Elimination (OpenJDK Migration)",
            timeframe="Short Term (Days 16-45)",
            focus="Migrate Oracle JDK/JRE containers and dependencies to Amazon Corretto or Eclipse Temurin.",
            owner="Platform Engineering & ITAM",
            finding_count=oracle_file_count,
            estimated_financial_impact_usd=oracle_java_exposure,
            actions=[
                f"Remediate {oracle_file_count} Oracle JDK/JRE indicator files using PB-ORACLE-OPENJDK.",
                "Purge Oracle Java SE binaries from CI/CD agents and developer endpoints.",
                "Archive tamper-evident SHA-256 evidence pack for Oracle LMS audit defense.",
            ],
        ),
        RemediationWave(
            wave_number=3,
            name="Wave 3: Broadcom/VMware & Microsoft True-Up Defense",
            timeframe="Medium Term (Days 46-75)",
            focus="Right-size physical/virtual core allocations and validate BYOL/SA entitlements.",
            owner="Infrastructure Architecture & Database Engineering",
            finding_count=len(other_comm_findings),
            estimated_financial_impact_usd=round(sum(other_comm_by_rule.values()), 2),
            actions=[
                f"Audit {len(other_comm_findings)} Broadcom/VMware and Microsoft SQL/Windows runtime indicators.",
                "Consolidate vSphere clusters against 16-core per CPU minimums and verify SQL passive failover rules.",
                "Evaluate managed cloud database or native compute alternatives prior to EA renewal.",
            ],
        ),
        RemediationWave(
            wave_number=4,
            name="Wave 4: Continuous SaaS Reclamation & Shift-Left CI Gates",
            timeframe="Ongoing (Days 76-90+)",
            focus="Automate 60-day seat reclamation, tool consolidation, and PR-level license gating.",
            owner="ITAM FinOps & DevSecOps",
            finding_count=len(other_saas) + len(weak_copyleft),
            estimated_financial_impact_usd=round(sum(s.estimated_annual_waste_usd for s in other_saas), 2),
            actions=[
                f"Reclaim inactive seats across {len(other_saas)} secondary SaaS applications and consolidate overlapping categories.",
                f"Verify dynamic linking and attribution bundles for {len(weak_copyleft)} weak-copyleft libraries.",
                "Enable the LicenseReady GitHub Action with --fail-on HIGH across all production repositories.",
            ],
        ),
    ]

    return RiskAndRoiSummary(
        ma_deal_risk_score=score,
        ma_readiness_rating=rating,
        total_oss_components=len(oss),
        strong_copyleft_count=len(strong_copyleft),
        weak_copyleft_count=len(weak_copyleft),
        permissive_count=len(permissive),
        unknown_license_count=len(unknown),
        active_ma_blockers=len(active_ma_blockers),
        waived_findings_count=waived_count,
        expired_waivers_count=expired_waivers,
        commercial_audit_exposure_usd=commercial_total,
        oracle_java_exposure_usd=oracle_java_exposure,
        openjdk_migration_cost_usd=openjdk_migration_cost,
        openjdk_annual_net_savings_usd=openjdk_net_savings,
        openjdk_roi_pct=openjdk_roi_pct,
        total_saas_annual_spend_usd=total_saas_spend,
        saas_annual_waste_usd=saas_waste,
        total_addressable_financial_impact_usd=total_addressable,
        remediation_waves=waves,
    )
