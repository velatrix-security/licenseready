"""Audited Legal Counsel license-waiver register with expiry and approver enforcement."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from licenseready.models import AssessmentReport, WaiverException


def load_waiver_exceptions(path: Path) -> List[WaiverException]:
    """Load legal counsel waiver exceptions from YAML or JSON."""
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        parsed = json.loads(raw_text)
    else:
        parsed = yaml.safe_load(raw_text)

    items = parsed.get("exceptions", []) if isinstance(parsed, dict) else (parsed or [])
    waivers: List[WaiverException] = []
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        waivers.append(
            WaiverException(
                waiver_id=str(item.get("waiver_id", f"WAIVER-{idx:03d}")),
                target_id=str(item.get("target_id", "")).strip(),
                reason=str(item.get("reason", "")).strip(),
                approver=str(item.get("approver", "")).strip(),
                ticket=str(item.get("ticket", "")).strip(),
                expires_on=str(item.get("expires_on", "")).strip(),
                scope=str(item.get("scope", "ALL")).strip(),
            )
        )
    return waivers


def _evaluate_waiver_status(waiver: WaiverException, today: dt.date) -> str:
    if not waiver.approver or not waiver.ticket or not waiver.reason:
        return "INVALID_METADATA"
    try:
        exp_date = dt.date.fromisoformat(waiver.expires_on)
    except ValueError:
        return "INVALID_EXPIRY"
    if exp_date < today:
        return "EXPIRED"
    return "ACTIVE"


def apply_waiver_exceptions(
    report: AssessmentReport,
    exceptions_path: Path,
    as_of_date: Optional[dt.date] = None,
) -> List[Dict[str, Any]]:
    """Apply active Legal Counsel waivers to OSS and commercial findings and log expired/invalid waivers."""
    today = as_of_date or dt.datetime.now(dt.timezone.utc).date()
    waivers = load_waiver_exceptions(exceptions_path)
    audit_log: List[Dict[str, Any]] = []

    for waiver in waivers:
        status = _evaluate_waiver_status(waiver, today)
        matched_ids: List[str] = []
        target_lower = waiver.target_id.lower()

        if status == "ACTIVE" and target_lower:
            for finding in report.license_findings:
                if (
                    finding.package_name.lower() == target_lower
                    or finding.finding_id.lower() == target_lower
                ):
                    finding.waived = True
                    finding.waiver_id = waiver.waiver_id
                    finding.waiver_status = "ACTIVE"
                    finding.waiver_expires_on = waiver.expires_on
                    finding.waiver_approver = waiver.approver
                    matched_ids.append(finding.finding_id)

            for cfinding in report.commercial_findings:
                if (
                    cfinding.rule_id.lower() == target_lower
                    or cfinding.finding_id.lower() == target_lower
                ):
                    cfinding.waived = True
                    cfinding.waiver_id = waiver.waiver_id
                    cfinding.waiver_status = "ACTIVE"
                    matched_ids.append(cfinding.finding_id)

        audit_log.append(
            {
                "waiver_id": waiver.waiver_id,
                "target_id": waiver.target_id,
                "approver": waiver.approver,
                "ticket": waiver.ticket,
                "expires_on": waiver.expires_on,
                "reason": waiver.reason,
                "status": status,
                "matched_finding_ids": matched_ids,
            }
        )

    report.exceptions_applied = audit_log
    return audit_log
