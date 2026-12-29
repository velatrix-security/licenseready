"""Deterministic scanner for real repositories, SBOMs, Dockerfiles, and SaaS/ITAM manifests."""

from __future__ import annotations

import csv
import datetime as dt
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from licenseready import __version__
from licenseready.knowledge import KnowledgeBase, load_knowledge_base
from licenseready.models import (
    AssessmentReport,
    CommercialExposureFinding,
    LicenseFinding,
    SaaSShelfwareFinding,
)

SKIP_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "reports",
    "backups",
    ".pytest_cache",
}


def _make_id(prefix: str, index: int) -> str:
    return f"{prefix}-{index:04d}"


def _build_license_finding(
    kb: KnowledgeBase,
    idx: int,
    package_name: str,
    version: str,
    ecosystem: str,
    raw_license: Optional[str],
    source_file: str,
) -> LicenseFinding:
    resolved_license = raw_license
    if not resolved_license or str(resolved_license).strip().upper() in ("", "UNKNOWN", "NONE"):
        known = kb.lookup_package_license(package_name)
        if known:
            resolved_license = known

    canonical_spdx, meta = kb.classify_spdx(resolved_license)
    replacement = kb.lookup_replacement(package_name)

    return LicenseFinding(
        finding_id=_make_id("OSS", idx),
        package_name=package_name,
        version=version or "unspecified",
        ecosystem=ecosystem,
        spdx_license=canonical_spdx,
        license_category=meta["category"],
        severity=meta["severity"],
        ma_blocker=bool(meta["ma_blocker"]),
        source_file=source_file,
        obligation=meta["obligation"],
        recommended_action=meta["recommended_action"],
        suggested_replacement=replacement,
    )


def _scan_package_json(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    findings: List[LicenseFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return findings

    idx = start_idx
    root_name = data.get("name")
    root_license = data.get("license")
    if root_name and root_license:
        findings.append(
            _build_license_finding(
                kb, idx, str(root_name), str(data.get("version", "0.0.0")), "npm", str(root_license), rel
            )
        )
        idx += 1

    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section, {})
        if isinstance(deps, dict):
            for pkg, ver in deps.items():
                findings.append(
                    _build_license_finding(kb, idx, str(pkg), str(ver), "npm", None, rel)
                )
                idx += 1
    return findings


def _scan_package_lock_json(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    findings: List[LicenseFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return findings

    idx = start_idx
    packages = data.get("packages", {})
    if isinstance(packages, dict) and packages:
        for pkg_path, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            pkg_name = meta.get("name") or pkg_path.replace("node_modules/", "").strip()
            if not pkg_name:
                continue
            ver = str(meta.get("version", "unspecified"))
            lic = meta.get("license")
            findings.append(_build_license_finding(kb, idx, str(pkg_name), ver, "npm", lic, rel))
            idx += 1
    else:
        deps = data.get("dependencies", {})
        if isinstance(deps, dict):
            for pkg_name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version", "unspecified"))
                lic = meta.get("license")
                findings.append(_build_license_finding(kb, idx, str(pkg_name), ver, "npm", lic, rel))
                idx += 1
    return findings


def _scan_requirements_txt(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    findings: List[LicenseFinding] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return findings

    idx = start_idx
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        lic_hint = None
        if "# license:" in line.lower():
            parts = re.split(r"#\s*license\s*:", line, flags=re.IGNORECASE)
            line = parts[0].strip()
            lic_hint = parts[1].strip()
        else:
            line = line.split("#", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~]+.+)?$", line)
        if not match:
            continue
        pkg = match.group(1)
        ver = (match.group(2) or "unspecified").strip()
        findings.append(_build_license_finding(kb, idx, pkg, ver, "pypi", lic_hint, rel))
        idx += 1
    return findings


def _scan_pyproject_toml(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    findings: List[LicenseFinding] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return findings

    idx = start_idx
    # Lightweight deterministic extraction compatible with Python 3.10+ without external toml deps
    dep_block = re.search(r"dependencies\s*=\s*\[(.*?)\]", text, flags=re.DOTALL)
    if dep_block:
        for item in re.findall(r'["\']([^"\']+)["\']', dep_block.group(1)):
            match = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~]+.+)?$", item.strip())
            if match:
                findings.append(
                    _build_license_finding(
                        kb, idx, match.group(1), (match.group(2) or "unspecified").strip(), "pypi", None, rel
                    )
                )
                idx += 1
    return findings


def _scan_pom_xml(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    findings: List[LicenseFinding] = []
    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except (OSError, ET.ParseError):
        return findings

    idx = start_idx
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    for dep in root.findall(f".//{ns}dependency"):
        group_el = dep.find(f"{ns}groupId")
        art_el = dep.find(f"{ns}artifactId")
        ver_el = dep.find(f"{ns}version")
        if art_el is None or not art_el.text:
            continue
        group_id = group_el.text.strip() if group_el is not None and group_el.text else ""
        artifact_id = art_el.text.strip()
        pkg = f"{group_id}:{artifact_id}" if group_id else artifact_id
        ver = ver_el.text.strip() if ver_el is not None and ver_el.text else "unspecified"
        findings.append(_build_license_finding(kb, idx, pkg, ver, "maven", None, rel))
        idx += 1
    return findings


def _scan_go_mod(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    findings: List[LicenseFinding] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return findings

    idx = start_idx
    in_require = False
    for raw in lines:
        line = raw.strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require ") and "(" not in line:
            parts = line.split()
            if len(parts) >= 3:
                findings.append(_build_license_finding(kb, idx, parts[1], parts[2], "go", None, rel))
                idx += 1
        elif in_require and line and not line.startswith("//"):
            parts = line.split()
            if len(parts) >= 2:
                findings.append(_build_license_finding(kb, idx, parts[0], parts[1], "go", None, rel))
                idx += 1
    return findings


def _scan_sbom_json(path: Path, rel: str, kb: KnowledgeBase, start_idx: int) -> List[LicenseFinding]:
    """Parse CycloneDX or SPDX JSON SBOM files."""
    findings: List[LicenseFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return findings

    if not isinstance(data, dict):
        return findings

    idx = start_idx
    # CycloneDX format
    if data.get("bomFormat") == "CycloneDX" or isinstance(data.get("components"), list):
        for comp in data.get("components", []):
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name", "")).strip()
            if not name:
                continue
            ver = str(comp.get("version", "unspecified"))
            lic_str = None
            licenses = comp.get("licenses", [])
            if isinstance(licenses, list) and licenses:
                first = licenses[0]
                if isinstance(first, dict):
                    if "expression" in first:
                        lic_str = first["expression"]
                    elif isinstance(first.get("license"), dict):
                        lic_str = first["license"].get("id") or first["license"].get("name")
            findings.append(_build_license_finding(kb, idx, name, ver, "sbom-cyclonedx", lic_str, rel))
            idx += 1
        return findings

    # SPDX JSON format
    if "spdxVersion" in data or isinstance(data.get("packages"), list):
        for pkg in data.get("packages", []):
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name", "")).strip()
            if not name:
                continue
            ver = str(pkg.get("versionInfo", "unspecified"))
            lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared")
            if lic in ("NOASSERTION", "NONE"):
                lic = None
            findings.append(_build_license_finding(kb, idx, name, ver, "sbom-spdx", lic, rel))
            idx += 1
    return findings


def _scan_commercial_indicators(
    path: Path,
    rel: str,
    kb: KnowledgeBase,
    employee_count: int,
    start_idx: int,
) -> List[CommercialExposureFinding]:
    """Detect Oracle Java SE, Broadcom/VMware, and Microsoft SQL/Windows audit triggers."""
    findings: List[CommercialExposureFinding] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return findings

    idx = start_idx
    for rule in kb.commercial_audit_rules:
        patterns = rule.get("detection_patterns", [])
        matched = next((p for p in patterns if p.lower() in content), None)
        if not matched:
            continue

        if rule["rule_id"] == "COMM-ORACLE-JAVA-SE":
            liability = kb.estimate_oracle_java_annual_liability(employee_count)
            action = (
                "Replace Oracle JDK/JRE base image or dependency with Amazon Corretto 21 or "
                "Eclipse Temurin 21 and retain removal proof for Oracle LMS audit defense."
            )
        else:
            cores = int(rule.get("default_estimated_cores", 32))
            rate = float(rule.get("annual_rate_usd_per_core", 350.0))
            liability = round(cores * rate, 2)
            action = (
                f"Execute {rule['remediation_playbook_id']} to verify entitlements, right-size "
                "core counts, and document audit defense evidence before renewal."
            )

        findings.append(
            CommercialExposureFinding(
                finding_id=_make_id("COMM", idx),
                rule_id=rule["rule_id"],
                vendor=rule["vendor"],
                product=rule["product"],
                severity=rule["severity"],
                pricing_model=rule["pricing_model"],
                source_file=rel,
                matched_indicator=matched,
                estimated_annual_liability_usd=liability,
                audit_trigger_summary=rule["audit_trigger_summary"],
                remediation_playbook_id=rule["remediation_playbook_id"],
                recommended_action=action,
            )
        )
        idx += 1
    return findings


def _parse_saas_manifest(manifest_path: Path, kb: KnowledgeBase) -> List[SaaSShelfwareFinding]:
    """Parse SaaS/ITAM CSV or JSON asset manifest and identify shelfware, overlaps, and renewal risks."""
    records: List[Dict[str, Any]] = []
    suffix = manifest_path.suffix.lower()

    if suffix == ".json":
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            records = [r for r in raw if isinstance(r, dict)]
        elif isinstance(raw, dict):
            records = [r for r in raw.get("applications", raw.get("saas_assets", [])) if isinstance(r, dict)]
    elif suffix == ".csv":
        with manifest_path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            records = [dict(row) for row in reader]

    thresholds = kb.saas_thresholds
    inactive_threshold = int(thresholds.get("inactive_days_threshold", 60))
    renewal_warn_days = int(thresholds.get("auto_renewal_warning_days", 60))
    min_util_pct = float(thresholds.get("minimum_utilization_pct", 75.0))

    # Detect overlapping tools by category
    category_counts: Dict[str, int] = {}
    for rec in records:
        cat = str(rec.get("category", "Uncategorized")).strip()
        category_counts[cat] = category_counts.get(cat, 0) + 1

    findings: List[SaaSShelfwareFinding] = []
    for idx, rec in enumerate(records, start=1):
        vendor = str(rec.get("vendor", "Unknown Vendor")).strip()
        app_name = str(rec.get("application_name", rec.get("application", vendor))).strip()
        category = str(rec.get("category", "Uncategorized")).strip()
        purchased = max(1, int(float(rec.get("purchased_seats", 0) or 0)))
        active = max(0, int(float(rec.get("active_seats", purchased) or 0)))
        inactive_60 = max(
            0,
            int(float(rec.get("inactive_seats_gt_60d", max(0, purchased - active)) or 0)),
        )
        unit_cost = max(0.0, float(rec.get("unit_annual_cost_usd", 0.0) or 0.0))
        days_to_renewal = int(float(rec.get("days_to_renewal", 180) or 180))
        notice_days = int(float(rec.get("auto_renewal_notice_days", 30) or 30))

        total_spend = round(purchased * unit_cost, 2)
        waste = round(inactive_60 * unit_cost, 2)
        util_pct = round((active / purchased) * 100.0, 1)

        issues: List[str] = []
        if inactive_60 > 0 and util_pct < min_util_pct:
            issues.append(f"SHELFWARE_INACTIVE_GT_{inactive_threshold}D")
        if category_counts.get(category, 0) > 1:
            issues.append("OVERLAPPING_TOOL_CATEGORY")
        if days_to_renewal <= max(notice_days + 15, renewal_warn_days):
            issues.append("AUTO_RENEWAL_NOTICE_WINDOW")

        if waste >= 50000 or ("AUTO_RENEWAL_NOTICE_WINDOW" in issues and waste >= 20000):
            severity = "CRITICAL"
        elif waste >= 20000 or len(issues) >= 2:
            severity = "HIGH"
        elif issues:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        rec_parts: List[str] = []
        if inactive_60 > 0:
            rec_parts.append(
                f"Reclaim {inactive_60} inactive seats (> {inactive_threshold} days) to save ${waste:,.0f}/year."
            )
        if "OVERLAPPING_TOOL_CATEGORY" in issues:
            rec_parts.append(f"Evaluate consolidating overlapping {category} tools at renewal.")
        if "AUTO_RENEWAL_NOTICE_WINDOW" in issues:
            rec_parts.append(
                f"Submit non-renewal or reduction notice immediately ({days_to_renewal}d to renewal, {notice_days}d notice required)."
            )
        if not rec_parts:
            rec_parts.append("Utilization within target threshold; review at next annual true-down.")

        findings.append(
            SaaSShelfwareFinding(
                finding_id=_make_id("SAAS", idx),
                vendor=vendor,
                application_name=app_name,
                category=category,
                purchased_seats=purchased,
                active_seats=active,
                inactive_seats_gt_60d=inactive_60,
                unit_annual_cost_usd=unit_cost,
                total_annual_spend_usd=total_spend,
                estimated_annual_waste_usd=waste,
                utilization_pct=util_pct,
                days_to_renewal=days_to_renewal,
                auto_renewal_notice_days=notice_days,
                severity=severity,
                issue_types=issues,
                recommended_action=" ".join(rec_parts),
            )
        )
    return findings


def scan_repository_and_assets(
    target_path: str | Path,
    saas_manifest_path: Optional[str | Path] = None,
    employee_count: int = 500,
    exceptions_path: Optional[str | Path] = None,
    kb_path: Optional[Path] = None,
) -> AssessmentReport:
    """Deterministically scan a local repository and optional SaaS/ITAM manifest."""
    from licenseready.engine.exceptions import apply_waiver_exceptions
    from licenseready.engine.risk_and_roi import compute_risk_and_roi

    kb = load_knowledge_base(kb_path)
    root = Path(target_path).resolve()
    now_utc = dt.datetime.now(dt.timezone.utc)
    assessment_id = f"LR-{now_utc.strftime('%Y%m%d-%H%M%S')}"

    scanned_files: List[str] = []
    license_findings: List[LicenseFinding] = []
    commercial_findings: List[CommercialExposureFinding] = []
    saas_findings: List[SaaSShelfwareFinding] = []

    if root.exists():
        candidates: List[Path] = []
        if root.is_file():
            candidates = [root]
            base_dir = root.parent
        else:
            base_dir = root
            for item in sorted(root.rglob("*")):
                if any(part in SKIP_DIRS for part in item.parts):
                    continue
                if item.is_file():
                    candidates.append(item)

        for file_path in candidates:
            name = file_path.name
            lower_name = name.lower()
            rel = str(file_path.relative_to(base_dir)).replace("\\", "/")
            matched_file = False

            if lower_name == "package.json":
                matched_file = True
                license_findings.extend(
                    _scan_package_json(file_path, rel, kb, len(license_findings) + 1)
                )
            elif lower_name == "package-lock.json":
                matched_file = True
                license_findings.extend(
                    _scan_package_lock_json(file_path, rel, kb, len(license_findings) + 1)
                )
            elif lower_name == "requirements.txt" or lower_name.endswith("-requirements.txt"):
                matched_file = True
                license_findings.extend(
                    _scan_requirements_txt(file_path, rel, kb, len(license_findings) + 1)
                )
            elif lower_name == "pyproject.toml":
                matched_file = True
                license_findings.extend(
                    _scan_pyproject_toml(file_path, rel, kb, len(license_findings) + 1)
                )
            elif lower_name == "pom.xml":
                matched_file = True
                license_findings.extend(
                    _scan_pom_xml(file_path, rel, kb, len(license_findings) + 1)
                )
            elif lower_name == "go.mod":
                matched_file = True
                license_findings.extend(
                    _scan_go_mod(file_path, rel, kb, len(license_findings) + 1)
                )
            elif lower_name.endswith(".json") and (
                "sbom" in lower_name or "cdx" in lower_name or "spdx" in lower_name or "bom" in lower_name
            ):
                matched_file = True
                license_findings.extend(
                    _scan_sbom_json(file_path, rel, kb, len(license_findings) + 1)
                )

            if (
                lower_name == "dockerfile"
                or lower_name.startswith("dockerfile.")
                or lower_name.endswith(".dockerfile")
                or lower_name in ("pom.xml", "requirements.txt", "package.json", "go.mod", "docker-compose.yml", "docker-compose.yaml")
                or lower_name.endswith(".tf")
            ):
                matched_file = True
                commercial_findings.extend(
                    _scan_commercial_indicators(
                        file_path, rel, kb, employee_count, len(commercial_findings) + 1
                    )
                )

            if matched_file:
                scanned_files.append(rel)

    saas_manifest_str: Optional[str] = None
    if saas_manifest_path:
        mpath = Path(saas_manifest_path).resolve()
        if mpath.exists() and mpath.is_file():
            saas_manifest_str = str(mpath)
            scanned_files.append(mpath.name)
            saas_findings = _parse_saas_manifest(mpath, kb)

    report = AssessmentReport(
        assessment_id=assessment_id,
        generated_at_utc=now_utc.isoformat(),
        scanner_version=__version__,
        mode="REAL_SCAN",
        target_path=str(root),
        saas_manifest_path=saas_manifest_str,
        employee_count=max(1, int(employee_count)),
        scanned_files=scanned_files,
        license_findings=license_findings,
        commercial_findings=commercial_findings,
        saas_findings=saas_findings,
        playbooks=kb.playbooks,
        evidence_pack_metadata={
            "purpose": "M&A Technical Due Diligence and Vendor Audit Defense Evidence Pack",
            "spdx_catalog_version": kb.data.get("schema_version"),
            "kb_last_verified": kb.data.get("last_verified"),
            "deterministic_engine": True,
        },
    )

    if exceptions_path:
        apply_waiver_exceptions(report, Path(exceptions_path))

    report.summary = compute_risk_and_roi(report)
    return report
