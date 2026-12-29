"""JSON-RPC 2.0 stdio MCP server for LicenseReady."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

# Ensure repo root is on sys.path when executed directly
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from licenseready import __version__
from licenseready.engine.analyzer import scan_repository_and_assets
from licenseready.engine.demo import generate_demo_assessment
from licenseready.engine.diff import compare_assessment_files
from licenseready.engine.exporters import export_all_artifacts
from licenseready.knowledge import load_knowledge_base, verify_knowledge_base


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_licenses_and_assets",
        "description": "Scan a local repository (package.json, requirements.txt, pom.xml, go.mod, Dockerfile, SBOMs) and optional SaaS CSV/JSON manifest.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository or directory path to scan"},
                "saas_manifest": {"type": "string", "description": "Optional SaaS/ITAM CSV or JSON file"},
                "employee_count": {"type": "integer", "default": 500},
                "exceptions_path": {"type": "string", "description": "Optional Legal Counsel waiver file"},
                "output_dir": {"type": "string", "description": "Optional output directory to write Evidence Pack"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "run_demo_license_audit",
        "description": "Run a full deterministic LicenseReady audit on a synthetic enterprise demo repo and SaaS portfolio.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "employee_count": {"type": "integer", "default": 1200},
                "output_dir": {"type": "string", "description": "Optional output directory for Evidence Pack"},
            },
        },
    },
    {
        "name": "get_audit_defense_summary",
        "description": "Read an existing LicenseReady assessment JSON file and return the CFO/GC Audit Defense Summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "assessment_json_path": {"type": "string", "description": "Path to a LicenseReady JSON report"},
            },
            "required": ["assessment_json_path"],
        },
    },
    {
        "name": "get_migration_playbook",
        "description": "Retrieve a verified remediation playbook (e.g., PB-ORACLE-OPENJDK, PB-OSS-COPYLEFT, PB-SAAS-SHELFWARE).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "playbook_id": {"type": "string", "description": "Playbook ID or empty string to list all playbooks"},
            },
        },
    },
    {
        "name": "compare_license_scans",
        "description": "Compare baseline and current LicenseReady JSON assessments to detect copyleft or audit exposure regressions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_path": {"type": "string"},
                "current_path": {"type": "string"},
            },
            "required": ["baseline_path", "current_path"],
        },
    },
    {
        "name": "verify_knowledge_base",
        "description": "Verify the LicenseReady SPDX and commercial audit knowledge base integrity and SHA-256 hash.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def handle_tool_call(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "scan_licenses_and_assets":
        report = scan_repository_and_assets(
            target_path=arguments["path"],
            saas_manifest_path=arguments.get("saas_manifest"),
            employee_count=int(arguments.get("employee_count", 500)),
            exceptions_path=arguments.get("exceptions_path"),
        )
        artifacts = export_all_artifacts(report, arguments["output_dir"]) if arguments.get("output_dir") else {}
        return {
            "assessment_id": report.assessment_id,
            "summary": report.summary.to_dict() if report.summary else {},
            "scanned_files": report.scanned_files,
            "artifacts": artifacts,
        }

    if name == "run_demo_license_audit":
        report = generate_demo_assessment(employee_count=int(arguments.get("employee_count", 1200)))
        artifacts = export_all_artifacts(report, arguments["output_dir"]) if arguments.get("output_dir") else {}
        return {
            "assessment_id": report.assessment_id,
            "summary": report.summary.to_dict() if report.summary else {},
            "artifacts": artifacts,
        }

    if name == "get_audit_defense_summary":
        p = Path(arguments["assessment_json_path"])
        data = json.loads(p.read_text(encoding="utf-8"))
        return {
            "assessment_id": data.get("assessment_id"),
            "generated_at_utc": data.get("generated_at_utc"),
            "mode": data.get("mode"),
            "summary": data.get("summary", {}),
        }

    if name == "get_migration_playbook":
        kb = load_knowledge_base()
        pb_id = (arguments.get("playbook_id") or "").strip()
        if not pb_id:
            return {"playbooks": kb.playbooks}
        pb = kb.get_playbook(pb_id)
        if not pb:
            return {"error": f"Playbook not found: {pb_id}", "available_ids": [p["playbook_id"] for p in kb.playbooks]}
        return pb

    if name == "compare_license_scans":
        return compare_assessment_files(Path(arguments["baseline_path"]), Path(arguments["current_path"]))

    if name == "verify_knowledge_base":
        return verify_knowledge_base()

    raise ValueError(f"Unknown tool: {name}")


def process_request(req: Dict[str, Any]) -> Dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "licenseready-mcp", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            payload = handle_tool_call(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = process_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
