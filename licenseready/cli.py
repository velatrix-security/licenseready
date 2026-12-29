"""Command-line interface for LicenseReady."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from licenseready import __version__
from licenseready.engine.analyzer import scan_repository_and_assets
from licenseready.engine.demo import generate_demo_assessment
from licenseready.engine.diff import compare_assessment_files
from licenseready.engine.exporters import export_all_artifacts
from licenseready.engine.remediation import execute_remediation, rollback_remediation
from licenseready.knowledge import verify_knowledge_base
from licenseready.models import AssessmentReport, SEVERITY_ORDER


def _check_fail_on(report: AssessmentReport, fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 99)
    for f in report.license_findings:
        if not f.waived and f.license_category != "PERMISSIVE":
            if SEVERITY_ORDER.get(f.severity, 0) >= threshold:
                return True
    for cf in report.commercial_findings:
        if not cf.waived and SEVERITY_ORDER.get(cf.severity, 0) >= threshold:
            return True
    return False


def _print_summary(report: AssessmentReport, artifacts: dict[str, str]) -> None:
    s = report.summary
    print(f"LicenseReady Assessment: {report.assessment_id} ({report.mode})")
    print(f"  Target Path:               {report.target_path}")
    print(f"  Scanned Files:             {len(report.scanned_files)}")
    if s:
        print(f"  M&A Deal-Risk Score:       {s.ma_deal_risk_score}/100 ({s.ma_readiness_rating})")
        print(f"  Active M&A Blockers:       {s.active_ma_blockers}")
        print(f"  Commercial Audit Exposure: ${s.commercial_audit_exposure_usd:,.2f}/yr")
        print(f"  SaaS Shelfware Waste:      ${s.saas_annual_waste_usd:,.2f}/yr")
        print(f"  OpenJDK Migration ROI:     {s.openjdk_roi_pct:.1f}%")
    print("  Generated Evidence Pack:")
    for key, val in artifacts.items():
        print(f"    - {key}: {val}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="licenseready",
        description="LicenseReady - Enterprise Software License, Open-Source Copyleft, and Vendor Audit Defense Platform",
    )
    parser.add_argument("--version", action="version", version=f"licenseready {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan a local repository and optional SaaS/ITAM manifest")
    p_scan.add_argument("--path", default=".", help="Repository or directory path to scan")
    p_scan.add_argument("--saas-manifest", default=None, help="Optional SaaS/ITAM CSV or JSON manifest")
    p_scan.add_argument("--employee-count", type=int, default=500, help="Enterprise employee count for Oracle Java pricing")
    p_scan.add_argument("--exceptions", default=None, help="Optional Legal Counsel waiver register (YAML/JSON)")
    p_scan.add_argument("--output-dir", default="reports", help="Output directory for timestamped Evidence Pack")
    p_scan.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None)

    # demo
    p_demo = sub.add_parser("demo", help="Run deterministic assessment against a synthetic enterprise demo workspace")
    p_demo.add_argument("--employee-count", type=int, default=1200, help="Enterprise employee count")
    p_demo.add_argument("--exceptions", default=None, help="Optional Legal Counsel waiver register")
    p_demo.add_argument("--output-dir", default="reports", help="Output directory for timestamped Evidence Pack")
    p_demo.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None)

    # diff
    p_diff = sub.add_parser("diff", help="Compare baseline and current LicenseReady JSON assessments")
    p_diff.add_argument("--baseline", required=True, help="Baseline assessment JSON file")
    p_diff.add_argument("--current", required=True, help="Current assessment JSON file")
    p_diff.add_argument("--output", default=None, help="Optional output path for diff JSON")

    # doctor
    sub.add_parser("doctor", help="Run pre-flight environment and knowledge base verification")

    # remediate
    p_rem = sub.add_parser("remediate", help="Generate or safely apply remediation actions (dry-run by default)")
    p_rem.add_argument("--path", default=".", help="Target repository path")
    p_rem.add_argument("--saas-manifest", default=None, help="Optional SaaS manifest")
    p_rem.add_argument("--employee-count", type=int, default=500, help="Enterprise employee count")
    p_rem.add_argument("--exceptions", default=None, help="Optional waiver exceptions file")
    p_rem.add_argument("--apply", action="store_true", help="Apply automatable safe patches (requires --approver and --ticket)")
    p_rem.add_argument("--approver", default=None, help="Approver name/email for audit log")
    p_rem.add_argument("--ticket", default=None, help="Change ticket ID (e.g., CHG-12345)")
    p_rem.add_argument("--backup-dir", default=None, help="Directory for pre-change backups")
    p_rem.add_argument("--rollback", default=None, help="Path to rollback-manifest.json to restore backed-up files")

    # catalog
    p_cat = sub.add_parser("catalog", help="Manage and verify the LicenseReady knowledge base")
    cat_sub = p_cat.add_subparsers(dest="catalog_cmd", required=True)
    p_cat_ver = cat_sub.add_parser("verify", help="Verify knowledge base schema, required rules, and SHA-256 hash")
    p_cat_ver.add_argument("--kb-path", default=None, help="Optional custom knowledge base JSON path")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan_repository_and_assets(
            target_path=args.path,
            saas_manifest_path=args.saas_manifest,
            employee_count=args.employee_count,
            exceptions_path=args.exceptions,
        )
        artifacts = export_all_artifacts(report, args.output_dir)
        _print_summary(report, artifacts)
        return 2 if _check_fail_on(report, args.fail_on) else 0

    if args.command == "demo":
        report = generate_demo_assessment(
            employee_count=args.employee_count,
            exceptions_path=args.exceptions,
        )
        artifacts = export_all_artifacts(report, args.output_dir)
        _print_summary(report, artifacts)
        return 2 if _check_fail_on(report, args.fail_on) else 0

    if args.command == "diff":
        result = compare_assessment_files(Path(args.baseline), Path(args.current))
        output_text = json.dumps(result, indent=2)
        if args.output:
            Path(args.output).write_text(output_text, encoding="utf-8")
        print(output_text)
        return 1 if result.get("regression_detected") else 0

    if args.command == "doctor":
        kb_status = verify_knowledge_base()
        status = {
            "python_version": sys.version.split()[0],
            "licenseready_version": __version__,
            "knowledge_base": kb_status,
            "healthy": kb_status.get("valid", False),
        }
        print(json.dumps(status, indent=2))
        return 0 if status["healthy"] else 1

    if args.command == "remediate":
        if args.rollback:
            res = rollback_remediation(Path(args.rollback))
            print(json.dumps(res, indent=2))
            return 0
        report = scan_repository_and_assets(
            target_path=args.path,
            saas_manifest_path=args.saas_manifest,
            employee_count=args.employee_count,
            exceptions_path=args.exceptions,
        )
        try:
            res = execute_remediation(
                report=report,
                target_root=Path(args.path),
                apply=args.apply,
                approver=args.approver,
                ticket=args.ticket,
                backup_dir=Path(args.backup_dir) if args.backup_dir else None,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "catalog" and args.catalog_cmd == "verify":
        res = verify_knowledge_base(Path(args.kb_path) if args.kb_path else None)
        print(json.dumps(res, indent=2))
        return 0 if res.get("valid") else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
