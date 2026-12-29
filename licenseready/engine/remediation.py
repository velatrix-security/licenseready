"""Approval-based remediation planner and safe executor with dry-run default, backup, and rollback."""

from __future__ import annotations

import datetime as dt
import json
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

from licenseready.models import AssessmentReport


def generate_remediation_plan(report: AssessmentReport) -> Dict[str, Any]:
    """Generate deterministic dependency replacement, OpenJDK migration, and seat reclamation actions."""
    actions: List[Dict[str, Any]] = []

    for f in report.license_findings:
        if f.ma_blocker and not f.waived:
            actions.append(
                {
                    "action_id": f"REM-{f.finding_id}",
                    "category": "OSS_DEPENDENCY_REPLACEMENT",
                    "target": f.package_name,
                    "source_file": f.source_file,
                    "current_state": f"{f.package_name} ({f.spdx_license})",
                    "target_state": f.suggested_replacement or "Permissive alternative or Legal Counsel waiver",
                    "risk_reduction": "Eliminates M&A strong-copyleft or unlicensed blocker",
                    "automatable_file_patch": False,
                }
            )

    for cf in report.commercial_findings:
        if cf.waived:
            continue
        is_oracle_docker = (
            cf.rule_id == "COMM-ORACLE-JAVA-SE"
            and "dockerfile" in cf.source_file.lower()
        )
        actions.append(
            {
                "action_id": f"REM-{cf.finding_id}",
                "category": "OPENJDK_MIGRATION" if cf.rule_id == "COMM-ORACLE-JAVA-SE" else "COMMERCIAL_AUDIT_DEFENSE",
                "target": cf.matched_indicator,
                "source_file": cf.source_file,
                "current_state": f"{cf.vendor} {cf.product} ({cf.matched_indicator})",
                "target_state": "amazoncorretto:21-alpine" if is_oracle_docker else cf.recommended_action,
                "estimated_annual_savings_usd": cf.estimated_annual_liability_usd,
                "automatable_file_patch": is_oracle_docker,
            }
        )

    for sf in report.saas_findings:
        if sf.inactive_seats_gt_60d > 0:
            actions.append(
                {
                    "action_id": f"REM-{sf.finding_id}",
                    "category": "SAAS_SEAT_RECLAMATION",
                    "target": sf.application_name,
                    "source_file": report.saas_manifest_path or "saas-manifest",
                    "current_state": f"{sf.purchased_seats} purchased / {sf.inactive_seats_gt_60d} inactive > 60d",
                    "target_state": f"Reduce license count to {sf.active_seats} seats before renewal ({sf.days_to_renewal}d)",
                    "estimated_annual_savings_usd": sf.estimated_annual_waste_usd,
                    "automatable_file_patch": False,
                }
            )

    return {
        "assessment_id": report.assessment_id,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "total_actions": len(actions),
        "actions": actions,
    }


def execute_remediation(
    report: AssessmentReport,
    target_root: Path,
    apply: bool = False,
    approver: Optional[str] = None,
    ticket: Optional[str] = None,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute remediation plan safely.
    - Dry-run is the strict default (apply=False).
    - Apply mode requires non-empty approver and ticket metadata.
    - Creates a timestamped backup directory and rollback manifest before modifying any file.
    """
    plan = generate_remediation_plan(report)
    if not apply:
        return {
            "mode": "DRY_RUN",
            "applied": False,
            "plan": plan,
            "modified_files": [],
            "backup_manifest": None,
            "message": "Dry-run completed. No files were modified. Pass --apply with --approver and --ticket to execute safe patches.",
        }

    if not approver or not approver.strip() or not ticket or not ticket.strip():
        raise ValueError("Apply mode requires both --approver and --ticket for audit trail governance.")

    now_stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    bdir = (Path(backup_dir) if backup_dir else Path(target_root) / "backups") / f"remediation-{now_stamp}"
    bdir.mkdir(parents=True, exist_ok=True)

    modified_files: List[Dict[str, str]] = []
    root = Path(target_root).resolve()

    for action in plan["actions"]:
        if not action.get("automatable_file_patch"):
            continue
        rel_file = action["source_file"]
        full_path = (root / rel_file).resolve()
        if not full_path.exists() or not full_path.is_file():
            continue

        # Preserve backup copy before modifying
        backup_file = bdir / Path(rel_file).name
        shutil.copy2(full_path, backup_file)

        original_text = full_path.read_text(encoding="utf-8")
        lines = original_text.splitlines()
        updated_lines = []
        changed = False
        for line in lines:
            if line.strip().lower().startswith("from ") and "oracle" in line.lower() and (
                "java" in line.lower() or "jdk" in line.lower() or "jre" in line.lower()
            ):
                updated_lines.append("FROM amazoncorretto:21-alpine")
                changed = True
            else:
                updated_lines.append(line)

        if changed:
            full_path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
            modified_files.append(
                {
                    "action_id": action["action_id"],
                    "original_path": str(full_path),
                    "backup_path": str(backup_file),
                    "change": "Replaced Oracle JDK base image with amazoncorretto:21-alpine",
                }
            )

    rollback_manifest_path = bdir / "rollback-manifest.json"
    rollback_manifest = {
        "assessment_id": report.assessment_id,
        "executed_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "approver": approver.strip(),
        "ticket": ticket.strip(),
        "modified_files": modified_files,
    }
    rollback_manifest_path.write_text(json.dumps(rollback_manifest, indent=2), encoding="utf-8")

    return {
        "mode": "APPLY",
        "applied": True,
        "approver": approver.strip(),
        "ticket": ticket.strip(),
        "plan": plan,
        "modified_files": modified_files,
        "backup_manifest": str(rollback_manifest_path),
    }


def rollback_remediation(rollback_manifest_path: Path) -> Dict[str, Any]:
    """Restore all files recorded in a remediation rollback manifest."""
    mpath = Path(rollback_manifest_path).resolve()
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    restored: List[str] = []

    for entry in manifest.get("modified_files", []):
        orig = Path(entry["original_path"])
        bak = Path(entry["backup_path"])
        if bak.exists():
            shutil.copy2(bak, orig)
            restored.append(str(orig))

    return {
        "rolled_back": True,
        "manifest": str(mpath),
        "restored_files": restored,
    }
