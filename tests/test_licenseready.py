"""Comprehensive pytest suite for LicenseReady core engine, exporters, waivers, remediation, and MCP server."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from licenseready.cli import main as cli_main
from licenseready.engine.analyzer import scan_repository_and_assets
from licenseready.engine.demo import generate_demo_assessment
from licenseready.engine.diff import compare_assessments
from licenseready.engine.exporters import export_all_artifacts, sanitize_spreadsheet_cell
from licenseready.engine.remediation import execute_remediation, rollback_remediation
from licenseready.knowledge import load_knowledge_base, verify_knowledge_base


def test_knowledge_base_verification() -> None:
    res = verify_knowledge_base()
    assert res["valid"] is True
    assert res["errors"] == []
    assert res["spdx_license_count"] >= 14
    assert res["commercial_rule_count"] >= 3
    assert len(res["sha256"]) == 64

    kb = load_knowledge_base()
    spdx, meta = kb.classify_spdx("AGPL-3.0")
    assert spdx == "AGPL-3.0"
    assert meta["category"] == "STRONG_COPYLEFT"
    assert meta["ma_blocker"] is True

    # OR expression picks least restrictive
    spdx_or, meta_or = kb.classify_spdx("MIT OR GPL-3.0")
    assert spdx_or == "MIT"
    assert meta_or["category"] == "PERMISSIVE"

    # AND expression picks most restrictive
    spdx_and, meta_and = kb.classify_spdx("Apache-2.0 AND GPL-3.0")
    assert spdx_and == "GPL-3.0"
    assert meta_and["category"] == "STRONG_COPYLEFT"


def test_real_repo_and_saas_scanning(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "payments-ui",
                "version": "1.0.0",
                "license": "MIT",
                "dependencies": {"react": "^18.3.1", "mongodb-server": "^7.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "FROM container-registry.oracle.com/java/jdk:21-oraclelinux8\nCMD ['java', '-version']\n",
        encoding="utf-8",
    )
    (tmp_path / "app-sbom.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "name": "itext7-core",
                        "version": "8.0.4",
                        "licenses": [{"license": {"id": "AGPL-3.0"}}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    saas_csv = tmp_path / "saas.csv"
    with saas_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=[
                "vendor",
                "application_name",
                "category",
                "purchased_seats",
                "active_seats",
                "inactive_seats_gt_60d",
                "unit_annual_cost_usd",
                "days_to_renewal",
                "auto_renewal_notice_days",
            ],
        )
        w.writeheader()
        w.writerow(
            {
                "vendor": "Zoom",
                "application_name": "=HYPERLINK(\"http://evil\",\"Zoom\")",
                "category": "Video Conferencing",
                "purchased_seats": 500,
                "active_seats": 300,
                "inactive_seats_gt_60d": 200,
                "unit_annual_cost_usd": 180,
                "days_to_renewal": 25,
                "auto_renewal_notice_days": 30,
            }
        )

    report = scan_repository_and_assets(
        target_path=tmp_path,
        saas_manifest_path=saas_csv,
        employee_count=1000,
    )
    assert report.mode == "REAL_SCAN"
    assert any(f.package_name == "itext7-core" and f.spdx_license == "AGPL-3.0" for f in report.license_findings)
    assert any(f.package_name == "mongodb-server" and f.spdx_license == "SSPL-1.0" for f in report.license_findings)
    assert any(c.rule_id == "COMM-ORACLE-JAVA-SE" for c in report.commercial_findings)
    assert len(report.saas_findings) == 1
    assert report.saas_findings[0].estimated_annual_waste_usd == 36000.0
    assert report.summary is not None
    assert report.summary.oracle_java_exposure_usd == 144000.0  # 1000 * $12/mo * 12
    assert report.summary.ma_deal_risk_score > 0


def test_demo_and_all_exporters_with_formula_safety_and_sha256(tmp_path: Path) -> None:
    report = generate_demo_assessment(employee_count=1200)
    assert report.mode == "DEMO"
    assert report.summary is not None
    assert report.summary.active_ma_blockers >= 4
    assert report.summary.oracle_java_exposure_usd > 0
    assert report.summary.saas_annual_waste_usd > 0
    assert len(report.summary.remediation_waves) == 4

    # Inject formula-like string into a package name to verify CSV & XLSX formula safety
    report.license_findings[0].package_name = "=CMD|' /C calc'!A0"
    assert sanitize_spreadsheet_cell("=1+1").startswith("'")
    assert sanitize_spreadsheet_cell("+SUM(A1)").startswith("'")
    assert sanitize_spreadsheet_cell("-10").startswith("'")
    assert sanitize_spreadsheet_cell("@test").startswith("'")

    artifacts = export_all_artifacts(report, tmp_path)
    expected_keys = {
        "json",
        "cyclonedx_lbom",
        "csv",
        "xlsx",
        "html",
        "markdown_brief",
        "sarif",
        "sha256_manifest",
    }
    assert set(artifacts.keys()) == expected_keys
    for p_str in artifacts.values():
        assert Path(p_str).exists()

    # Verify CSV formula neutralization
    csv_text = Path(artifacts["csv"]).read_text(encoding="utf-8")
    assert "'=CMD|' /C calc'!A0" in csv_text

    # Verify XLSX has 4 sheets and formula neutralization
    with zipfile.ZipFile(artifacts["xlsx"], "r") as zf:
        names = set(zf.namelist())
        assert "xl/workbook.xml" in names
        assert "xl/worksheets/sheet1.xml" in names
        assert "xl/worksheets/sheet2.xml" in names
        assert "xl/worksheets/sheet3.xml" in names
        assert "xl/worksheets/sheet4.xml" in names
        wb_xml = zf.read("xl/workbook.xml").decode("utf-8")
        assert "CFO_GC_Audit_Summary" in wb_xml
        assert "OSS_Copyleft_Risks" in wb_xml
        assert "Commercial_Audit_Exposure" in wb_xml
        assert "SaaS_Shelfware" in wb_xml
        sheet2_xml = zf.read("xl/worksheets/sheet2.xml").decode("utf-8")
        assert "'=CMD|" in sheet2_xml

    # Verify SARIF 2.1.0 structure
    sarif = json.loads(Path(artifacts["sarif"]).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) > 0

    # Verify CycloneDX 1.6 LBOM
    cdx = json.loads(Path(artifacts["cyclonedx_lbom"]).read_text(encoding="utf-8"))
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.6"

    # Verify SHA-256 tamper-evident manifest matches every file on disk
    manifest = json.loads(Path(artifacts["sha256_manifest"]).read_text(encoding="utf-8"))
    assert manifest["algorithm"] == "SHA-256"
    assert len(manifest["artifacts"]) == 7
    for entry in manifest["artifacts"]:
        fpath = tmp_path / entry["filename"]
        actual_hash = hashlib.sha256(fpath.read_bytes()).hexdigest()
        assert actual_hash == entry["sha256"]


def test_waiver_exceptions_active_and_expired(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("pymupdf==1.24.10\n", encoding="utf-8")
    exc_file = tmp_path / "exceptions.yaml"
    exc_file.write_text(
        """exceptions:
  - waiver_id: W-001
    target_id: pymupdf
    reason: Internal-only batch PDF parser approved by Legal Counsel
    approver: gc@example.com
    ticket: LEGAL-402
    expires_on: "2099-12-31"
  - waiver_id: W-002
    target_id: expired-pkg
    reason: Expired test waiver
    approver: gc@example.com
    ticket: LEGAL-101
    expires_on: "2020-01-01"
""",
        encoding="utf-8",
    )

    report = scan_repository_and_assets(tmp_path, exceptions_path=exc_file)
    pymupdf_finding = next(f for f in report.license_findings if f.package_name == "pymupdf")
    assert pymupdf_finding.waived is True
    assert pymupdf_finding.waiver_id == "W-001"
    assert report.summary is not None
    assert report.summary.active_ma_blockers == 0
    assert report.summary.waived_findings_count == 1
    assert report.summary.expired_waivers_count == 1


def test_diff_engine() -> None:
    base = generate_demo_assessment(employee_count=1200).to_dict()
    curr = generate_demo_assessment(employee_count=1200).to_dict()
    # Simulate resolving one commercial finding in current
    curr["commercial_findings"] = curr["commercial_findings"][1:]
    diff = compare_assessments(base, curr)
    assert diff["resolved_commercial_findings_count"] == 1
    assert diff["new_commercial_findings_count"] == 0


def test_remediation_dry_run_approval_and_rollback(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    original_content = "FROM container-registry.oracle.com/java/jdk:21-oraclelinux8\nWORKDIR /app\n"
    dockerfile.write_text(original_content, encoding="utf-8")

    report = scan_repository_and_assets(tmp_path, employee_count=500)

    # 1. Dry-run default does not touch Dockerfile
    dry = execute_remediation(report, tmp_path, apply=False)
    assert dry["mode"] == "DRY_RUN"
    assert dry["applied"] is False
    assert dockerfile.read_text(encoding="utf-8") == original_content

    # 2. Apply without approver/ticket raises ValueError
    with pytest.raises(ValueError):
        execute_remediation(report, tmp_path, apply=True)

    # 3. Apply with approver and ticket patches Dockerfile and creates backup
    applied = execute_remediation(
        report,
        tmp_path,
        apply=True,
        approver="vp-eng@example.com",
        ticket="CHG-88412",
        backup_dir=tmp_path / "backups",
    )
    assert applied["mode"] == "APPLY"
    assert applied["applied"] is True
    assert len(applied["modified_files"]) == 1
    assert "FROM amazoncorretto:21-alpine" in dockerfile.read_text(encoding="utf-8")

    # 4. Rollback restores original Dockerfile verbatim
    rb = rollback_remediation(Path(applied["backup_manifest"]))
    assert rb["rolled_back"] is True
    assert dockerfile.read_text(encoding="utf-8") == original_content


def test_cli_commands(tmp_path: Path) -> None:
    assert cli_main(["doctor"]) == 0
    assert cli_main(["catalog", "verify"]) == 0
    out_dir = tmp_path / "cli_out"
    assert cli_main(["demo", "--employee-count", "800", "--output-dir", str(out_dir)]) == 0
    assert len(list(out_dir.glob("licenseready-*"))) == 8


def test_mcp_server_jsonrpc() -> None:
    server_script = Path(__file__).resolve().parent.parent / "mcp-server" / "server.py"
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "verify_knowledge_base", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "get_migration_playbook", "arguments": {"playbook_id": "PB-ORACLE-OPENJDK"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "run_demo_license_audit", "arguments": {"employee_count": 500}},
        },
    ]
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, str(server_script)],
        input=stdin_payload,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    responses = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(responses) == 5

    # tools/list exposes all 6 tools
    tools = responses[1]["result"]["tools"]
    tool_names = {t["name"] for t in tools}
    assert tool_names == {
        "scan_licenses_and_assets",
        "run_demo_license_audit",
        "get_audit_defense_summary",
        "get_migration_playbook",
        "compare_license_scans",
        "verify_knowledge_base",
    }

    # verify_knowledge_base tool result
    kb_res = json.loads(responses[2]["result"]["content"][0]["text"])
    assert kb_res["valid"] is True

    # get_migration_playbook result
    pb_res = json.loads(responses[3]["result"]["content"][0]["text"])
    assert pb_res["playbook_id"] == "PB-ORACLE-OPENJDK"

    # run_demo_license_audit result
    demo_res = json.loads(responses[4]["result"]["content"][0]["text"])
    assert demo_res["summary"]["oracle_java_exposure_usd"] > 0
