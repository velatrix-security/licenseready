"""Deterministic comparison engine between baseline and current LicenseReady assessments."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Set


def _oss_key(item: Dict[str, Any]) -> str:
    return f"{item.get('ecosystem','')}:{item.get('package_name','')}:{item.get('spdx_license','')}:{item.get('source_file','')}"


def _comm_key(item: Dict[str, Any]) -> str:
    return f"{item.get('rule_id','')}:{item.get('source_file','')}:{item.get('matched_indicator','')}"


def compare_assessments(
    baseline_data: Dict[str, Any],
    current_data: Dict[str, Any],
) -> Dict[str, Any]:
    """Compare two serialized LicenseReady assessment dictionaries."""
    base_oss = {_oss_key(f): f for f in baseline_data.get("license_findings", [])}
    curr_oss = {_oss_key(f): f for f in current_data.get("license_findings", [])}

    base_comm = {_comm_key(f): f for f in baseline_data.get("commercial_findings", [])}
    curr_comm = {_comm_key(f): f for f in current_data.get("commercial_findings", [])}

    new_oss_keys: Set[str] = set(curr_oss.keys()) - set(base_oss.keys())
    resolved_oss_keys: Set[str] = set(base_oss.keys()) - set(curr_oss.keys())

    new_comm_keys: Set[str] = set(curr_comm.keys()) - set(base_comm.keys())
    resolved_comm_keys: Set[str] = set(base_comm.keys()) - set(curr_comm.keys())

    base_sum = baseline_data.get("summary") or {}
    curr_sum = current_data.get("summary") or {}

    base_score = int(base_sum.get("ma_deal_risk_score", 0))
    curr_score = int(curr_sum.get("ma_deal_risk_score", 0))
    base_comm_usd = float(base_sum.get("commercial_audit_exposure_usd", 0.0))
    curr_comm_usd = float(curr_sum.get("commercial_audit_exposure_usd", 0.0))
    base_saas_usd = float(base_sum.get("saas_annual_waste_usd", 0.0))
    curr_saas_usd = float(curr_sum.get("saas_annual_waste_usd", 0.0))

    new_oss: List[Dict[str, Any]] = [curr_oss[k] for k in sorted(new_oss_keys)]
    resolved_oss: List[Dict[str, Any]] = [base_oss[k] for k in sorted(resolved_oss_keys)]
    new_comm: List[Dict[str, Any]] = [curr_comm[k] for k in sorted(new_comm_keys)]
    resolved_comm: List[Dict[str, Any]] = [base_comm[k] for k in sorted(resolved_comm_keys)]

    regression_detected = (
        curr_score > base_score
        or any(f.get("ma_blocker") and not f.get("waived") for f in new_oss)
        or len(new_comm) > 0
    )

    return {
        "baseline_assessment_id": baseline_data.get("assessment_id"),
        "current_assessment_id": current_data.get("assessment_id"),
        "ma_deal_risk_delta": curr_score - base_score,
        "commercial_exposure_delta_usd": round(curr_comm_usd - base_comm_usd, 2),
        "saas_waste_delta_usd": round(curr_saas_usd - base_saas_usd, 2),
        "new_oss_findings_count": len(new_oss),
        "resolved_oss_findings_count": len(resolved_oss),
        "new_commercial_findings_count": len(new_comm),
        "resolved_commercial_findings_count": len(resolved_comm),
        "regression_detected": regression_detected,
        "new_oss_findings": new_oss,
        "resolved_oss_findings": resolved_oss,
        "new_commercial_findings": new_comm,
        "resolved_commercial_findings": resolved_comm,
    }


def compare_assessment_files(baseline_path: Path, current_path: Path) -> Dict[str, Any]:
    """Load two JSON assessment files from disk and compare them."""
    base = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    curr = json.loads(Path(current_path).read_text(encoding="utf-8"))
    return compare_assessments(base, curr)
