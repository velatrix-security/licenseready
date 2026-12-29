"""Multi-format enterprise exporters with CSV/XLSX formula-injection safety and SHA-256 manifest."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List
from xml.sax.saxutils import escape as xml_escape

from licenseready.models import AssessmentReport

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_spreadsheet_cell(value: Any) -> str:
    """Prevent CSV/Excel formula injection (CWE-1236) by prefixing dangerous leading characters."""
    text = "" if value is None else str(value)
    if text and text[0] in FORMULA_PREFIXES:
        return "'" + text
    return text


def export_json(report: AssessmentReport, path: Path) -> Path:
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def export_cyclonedx_lbom(report: AssessmentReport, path: Path) -> Path:
    """Export CycloneDX 1.6 License BOM (LBOM) JSON."""
    components = []
    for f in report.license_findings:
        comp = {
            "type": "library",
            "bom-ref": f"{f.ecosystem}/{f.package_name}@{f.version}",
            "name": f.package_name,
            "version": f.version,
            "licenses": [{"license": {"id": f.spdx_license}}],
            "properties": [
                {"name": "licenseready:ecosystem", "value": f.ecosystem},
                {"name": "licenseready:category", "value": f.license_category},
                {"name": "licenseready:severity", "value": f.severity},
                {"name": "licenseready:ma_blocker", "value": str(f.ma_blocker).lower()},
                {"name": "licenseready:source_file", "value": f.source_file},
                {"name": "licenseready:waived", "value": str(f.waived).lower()},
            ],
        }
        components.append(comp)

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{hashlib.sha256(report.assessment_id.encode('utf-8')).hexdigest()[:32]}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at_utc,
            "tools": [
                {
                    "vendor": "LicenseReady",
                    "name": "licenseready",
                    "version": report.scanner_version,
                }
            ],
            "component": {
                "type": "application",
                "name": Path(report.target_path).name or "enterprise-target",
            },
        },
        "components": components,
    }
    path.write_text(json.dumps(bom, indent=2), encoding="utf-8")
    return path


def export_csv(report: AssessmentReport, path: Path) -> Path:
    """Export formula-safe unified CSV covering OSS, Commercial, and SaaS findings."""
    fieldnames = [
        "domain",
        "finding_id",
        "name_or_product",
        "license_or_vendor",
        "category_or_model",
        "severity",
        "ma_blocker",
        "waived",
        "estimated_annual_impact_usd",
        "source_file",
        "recommended_action",
    ]
    rows: List[Dict[str, Any]] = []

    for f in report.license_findings:
        rows.append(
            {
                "domain": "OSS_LICENSE",
                "finding_id": f.finding_id,
                "name_or_product": f"{f.package_name}@{f.version}",
                "license_or_vendor": f.spdx_license,
                "category_or_model": f.license_category,
                "severity": f.severity,
                "ma_blocker": str(f.ma_blocker),
                "waived": str(f.waived),
                "estimated_annual_impact_usd": "0.00",
                "source_file": f.source_file,
                "recommended_action": f.recommended_action,
            }
        )

    for cf in report.commercial_findings:
        rows.append(
            {
                "domain": "COMMERCIAL_AUDIT",
                "finding_id": cf.finding_id,
                "name_or_product": cf.product,
                "license_or_vendor": cf.vendor,
                "category_or_model": cf.pricing_model,
                "severity": cf.severity,
                "ma_blocker": "True" if cf.severity == "CRITICAL" else "False",
                "waived": str(cf.waived),
                "estimated_annual_impact_usd": f"{cf.estimated_annual_liability_usd:.2f}",
                "source_file": cf.source_file,
                "recommended_action": cf.recommended_action,
            }
        )

    for sf in report.saas_findings:
        rows.append(
            {
                "domain": "SAAS_SHELFWARE",
                "finding_id": sf.finding_id,
                "name_or_product": sf.application_name,
                "license_or_vendor": sf.vendor,
                "category_or_model": sf.category,
                "severity": sf.severity,
                "ma_blocker": "False",
                "waived": "False",
                "estimated_annual_impact_usd": f"{sf.estimated_annual_waste_usd:.2f}",
                "source_file": report.saas_manifest_path or "saas-manifest",
                "recommended_action": sf.recommended_action,
            }
        )

    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            safe_row = {k: sanitize_spreadsheet_cell(v) for k, v in row.items()}
            writer.writerow(safe_row)
    return path


def _col_letter(col_idx: int) -> str:
    result = ""
    while col_idx > 0:
        col_idx, rem = divmod(col_idx - 1, 26)
        result = chr(65 + rem) + result
    return result


def _build_sheet_xml(headers: List[str], rows: List[List[Any]]) -> str:
    all_rows = [headers] + rows
    lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        "<sheetData>",
    ]
    for r_idx, row in enumerate(all_rows, start=1):
        lines.append(f'<row r="{r_idx}">')
        for c_idx, val in enumerate(row, start=1):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            if isinstance(val, (int, float)) and not isinstance(val, bool) and r_idx > 1:
                lines.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                safe_str = xml_escape(sanitize_spreadsheet_cell(val))
                lines.append(f'<c r="{ref}" t="inlineStr"><is><t>{safe_str}</t></is></c>')
        lines.append("</row>")
    lines.append("</sheetData></worksheet>")
    return "".join(lines)


def export_xlsx(report: AssessmentReport, path: Path) -> Path:
    """Zero-dependency multi-sheet OOXML .xlsx workbook with formula-injection protection."""
    summary = report.summary
    summary_rows: List[List[Any]] = [
        ["Assessment ID", report.assessment_id],
        ["Generated At (UTC)", report.generated_at_utc],
        ["Mode", report.mode],
        ["Target Path", report.target_path],
        ["Enterprise Employee Count", report.employee_count],
        ["M&A Deal-Risk Score (0-100)", summary.ma_deal_risk_score if summary else 0],
        ["M&A Readiness Rating", summary.ma_readiness_rating if summary else "UNKNOWN"],
        ["Active M&A Copyleft Blockers", summary.active_ma_blockers if summary else 0],
        ["Commercial Vendor Audit Exposure (USD/yr)", summary.commercial_audit_exposure_usd if summary else 0.0],
        ["Oracle Java SE Exposure (USD/yr)", summary.oracle_java_exposure_usd if summary else 0.0],
        ["OpenJDK Migration Cost Estimate (USD)", summary.openjdk_migration_cost_usd if summary else 0.0],
        ["OpenJDK Year-1 Net Savings (USD)", summary.openjdk_annual_net_savings_usd if summary else 0.0],
        ["OpenJDK Migration ROI (%)", summary.openjdk_roi_pct if summary else 0.0],
        ["Total SaaS Annual Spend (USD/yr)", summary.total_saas_annual_spend_usd if summary else 0.0],
        ["SaaS Shelfware Annual Waste (USD/yr)", summary.saas_annual_waste_usd if summary else 0.0],
        ["Total Addressable Financial Impact (USD/yr)", summary.total_addressable_financial_impact_usd if summary else 0.0],
    ]

    oss_headers = [
        "Finding ID",
        "Package",
        "Version",
        "Ecosystem",
        "SPDX License",
        "Category",
        "Severity",
        "M&A Blocker",
        "Waived",
        "Source File",
        "Suggested Replacement",
        "Recommended Action",
    ]
    oss_rows = [
        [
            f.finding_id,
            f.package_name,
            f.version,
            f.ecosystem,
            f.spdx_license,
            f.license_category,
            f.severity,
            str(f.ma_blocker),
            str(f.waived),
            f.source_file,
            f.suggested_replacement or "",
            f.recommended_action,
        ]
        for f in report.license_findings
    ]

    comm_headers = [
        "Finding ID",
        "Rule ID",
        "Vendor",
        "Product",
        "Severity",
        "Pricing Model",
        "Matched Indicator",
        "Estimated Annual Liability (USD)",
        "Source File",
        "Playbook ID",
        "Recommended Action",
    ]
    comm_rows = [
        [
            c.finding_id,
            c.rule_id,
            c.vendor,
            c.product,
            c.severity,
            c.pricing_model,
            c.matched_indicator,
            c.estimated_annual_liability_usd,
            c.source_file,
            c.remediation_playbook_id,
            c.recommended_action,
        ]
        for c in report.commercial_findings
    ]

    saas_headers = [
        "Finding ID",
        "Vendor",
        "Application",
        "Category",
        "Purchased Seats",
        "Active Seats",
        "Inactive > 60d",
        "Utilization %",
        "Annual Spend (USD)",
        "Annual Waste (USD)",
        "Days to Renewal",
        "Notice Days",
        "Severity",
        "Issues",
        "Recommended Action",
    ]
    saas_rows = [
        [
            s.finding_id,
            s.vendor,
            s.application_name,
            s.category,
            s.purchased_seats,
            s.active_seats,
            s.inactive_seats_gt_60d,
            s.utilization_pct,
            s.total_annual_spend_usd,
            s.estimated_annual_waste_usd,
            s.days_to_renewal,
            s.auto_renewal_notice_days,
            s.severity,
            ", ".join(s.issue_types),
            s.recommended_action,
        ]
        for s in report.saas_findings
    ]

    sheets = [
        ("CFO_GC_Audit_Summary", ["Metric", "Value"], summary_rows),
        ("OSS_Copyleft_Risks", oss_headers, oss_rows),
        ("Commercial_Audit_Exposure", comm_headers, comm_rows),
        ("SaaS_Shelfware", saas_headers, saas_rows),
    ]

    content_types = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    ]
    for i in range(1, len(sheets) + 1):
        content_types.append(
            f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
    content_types.append("</Types>")

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )

    wb_sheets = []
    wb_rels = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    ]
    for i, (sheet_name, _, _) in enumerate(sheets, start=1):
        wb_sheets.append(f'<sheet name="{xml_escape(sheet_name)}" sheetId="{i}" r:id="rId{i}"/>')
        wb_rels.append(
            f'<Relationship Id="rId{i}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{i}.xml"/>'
        )
    wb_rels.append("</Relationships>")

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{''.join(wb_sheets)}</sheets></workbook>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "".join(content_types))
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", "".join(wb_rels))
        for i, (_, headers, rows) in enumerate(sheets, start=1):
            zf.writestr(f"xl/worksheets/sheet{i}.xml", _build_sheet_xml(headers, rows))
    return path


def export_markdown_brief(report: AssessmentReport, path: Path) -> Path:
    """Export CFO and General Counsel Board Brief in Markdown."""
    s = report.summary
    lines = [
        f"# LicenseReady CFO & General Counsel Audit Defense Brief ({report.assessment_id})",
        "",
        f"- **Generated (UTC):** {report.generated_at_utc}",
        f"- **Mode:** {report.mode}",
        f"- **Target Scope:** `{report.target_path}`",
        f"- **Enterprise Employee Headcount:** {report.employee_count:,}",
        "",
        "## 1. Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| M&A Deal-Risk Score | {s.ma_deal_risk_score if s else 0} / 100 ({s.ma_readiness_rating if s else 'UNKNOWN'}) |",
        f"| Active M&A Copyleft / Unlicensed Blockers | {s.active_ma_blockers if s else 0} |",
        f"| Commercial Vendor Audit Exposure | ${s.commercial_audit_exposure_usd if s else 0:,.2f} / year |",
        f"| Oracle Java SE Annual Liability Estimate | ${s.oracle_java_exposure_usd if s else 0:,.2f} / year |",
        f"| OpenJDK Migration ROI (Year 1) | {s.openjdk_roi_pct if s else 0:.1f}% (Net Savings: ${s.openjdk_annual_net_savings_usd if s else 0:,.2f}) |",
        f"| SaaS Shelfware Annual Waste | ${s.saas_annual_waste_usd if s else 0:,.2f} / year |",
        f"| Total Addressable Financial Impact | ${s.total_addressable_financial_impact_usd if s else 0:,.2f} / year |",
        "",
        "## 2. Priority Open-Source Copyleft & M&A Blockers",
        "",
        "| Finding | Package | SPDX License | Category | Severity | Source | Suggested Replacement |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    blockers = [f for f in report.license_findings if f.ma_blocker]
    if blockers:
        for f in blockers:
            lines.append(
                f"| {f.finding_id} | `{f.package_name}@{f.version}` | {f.spdx_license} | "
                f"{f.license_category} | {f.severity} | `{f.source_file}` | {f.suggested_replacement or 'Legal review'} |"
            )
    else:
        lines.append("| None | - | - | - | - | - | No active M&A copyleft blockers detected |")

    lines.extend(
        [
            "",
            "## 3. Commercial Vendor Audit Triggers",
            "",
            "| Finding | Vendor | Product | Indicator | Est. Annual Liability (USD) | Source |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    if report.commercial_findings:
        for cf in report.commercial_findings:
            lines.append(
                f"| {cf.finding_id} | {cf.vendor} | {cf.product} | `{cf.matched_indicator}` | "
                f"${cf.estimated_annual_liability_usd:,.2f} | `{cf.source_file}` |"
            )
    else:
        lines.append("| None | - | - | - | $0.00 | No commercial triggers detected |")

    lines.extend(["", "## 4. Four-Wave Remediation Roadmap", ""])
    if s:
        for w in s.remediation_waves:
            lines.append(
                f"### Wave {w.wave_number}: {w.name} ({w.timeframe}) - Impact: ${w.estimated_financial_impact_usd:,.2f}"
            )
            lines.append(f"- **Owner:** {w.owner}")
            lines.append(f"- **Focus:** {w.focus}")
            for act in w.actions:
                lines.append(f"  - {act}")
            lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def export_html_dashboard(report: AssessmentReport, path: Path) -> Path:
    """Export self-contained offline HTML executive dashboard."""
    s = report.summary

    def esc(val: Any) -> str:
        return html.escape("" if val is None else str(val))

    oss_rows_html = "".join(
        f"<tr><td>{esc(f.finding_id)}</td><td><code>{esc(f.package_name)}@{esc(f.version)}</code></td>"
        f"<td>{esc(f.spdx_license)}</td><td>{esc(f.license_category)}</td>"
        f"<td><span class='badge {esc(f.severity.lower())}'>{esc(f.severity)}</span></td>"
        f"<td>{'Yes' if f.ma_blocker else 'No'}</td><td>{esc(f.source_file)}</td></tr>"
        for f in report.license_findings
    )
    comm_rows_html = "".join(
        f"<tr><td>{esc(c.finding_id)}</td><td>{esc(c.vendor)}</td><td>{esc(c.product)}</td>"
        f"<td><code>{esc(c.matched_indicator)}</code></td><td>${c.estimated_annual_liability_usd:,.2f}</td>"
        f"<td>{esc(c.source_file)}</td></tr>"
        for c in report.commercial_findings
    )
    saas_rows_html = "".join(
        f"<tr><td>{esc(sf.finding_id)}</td><td>{esc(sf.application_name)}</td><td>{esc(sf.category)}</td>"
        f"<td>{sf.purchased_seats}</td><td>{sf.inactive_seats_gt_60d}</td><td>{sf.utilization_pct:.1f}%</td>"
        f"<td>${sf.estimated_annual_waste_usd:,.2f}</td><td>{sf.days_to_renewal}d</td></tr>"
        for sf in report.saas_findings
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LicenseReady Executive Audit Defense Dashboard - {esc(report.assessment_id)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
  header {{ background: #1e293b; padding: 24px 32px; border-bottom: 1px solid #334155; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; color: #f8fafc; }}
  .sub {{ color: #94a3b8; font-size: 13px; }}
  main {{ padding: 24px 32px; max-width: 1400px; margin: 0 auto; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 28px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 18px; }}
  .kpi .label {{ font-size: 12px; text-transform: uppercase; color: #94a3b8; letter-spacing: 0.05em; }}
  .kpi .value {{ font-size: 26px; font-weight: 700; margin-top: 6px; color: #38bdf8; }}
  section {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; margin-bottom: 24px; }}
  h2 {{ margin: 0 0 14px; font-size: 18px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; }}
  th {{ color: #94a3b8; font-weight: 600; background: #0f172a; }}
  .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge.critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge.high {{ background: #7c2d12; color: #fed7aa; }}
  .badge.medium {{ background: #713f12; color: #fef08a; }}
  .badge.low {{ background: #14532d; color: #bbf7d0; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
</style>
</head>
<body>
<header>
  <h1>LicenseReady Audit Defense & M&amp;A Due Diligence Dashboard</h1>
  <div class="sub">Assessment {esc(report.assessment_id)} | Generated {esc(report.generated_at_utc)} | Mode: {esc(report.mode)} | Employees: {report.employee_count:,}</div>
</header>
<main>
  <div class="kpi-grid">
    <div class="kpi"><div class="label">M&amp;A Deal-Risk Score</div><div class="value">{s.ma_deal_risk_score if s else 0} / 100 ({esc(s.ma_readiness_rating if s else 'UNKNOWN')})</div></div>
    <div class="kpi"><div class="label">Active M&amp;A Blockers</div><div class="value">{s.active_ma_blockers if s else 0}</div></div>
    <div class="kpi"><div class="label">Commercial Audit Exposure</div><div class="value">${s.commercial_audit_exposure_usd if s else 0:,.0f}/yr</div></div>
    <div class="kpi"><div class="label">SaaS Shelfware Waste</div><div class="value">${s.saas_annual_waste_usd if s else 0:,.0f}/yr</div></div>
    <div class="kpi"><div class="label">OpenJDK Migration ROI</div><div class="value">{s.openjdk_roi_pct if s else 0:.1f}%</div></div>
  </div>
  <section>
    <h2>Open-Source &amp; SBOM License Findings ({len(report.license_findings)})</h2>
    <table><thead><tr><th>ID</th><th>Package</th><th>SPDX</th><th>Category</th><th>Severity</th><th>M&amp;A Blocker</th><th>Source</th></tr></thead>
    <tbody>{oss_rows_html or '<tr><td colspan="7">No OSS findings.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Commercial Vendor Audit Exposure ({len(report.commercial_findings)})</h2>
    <table><thead><tr><th>ID</th><th>Vendor</th><th>Product</th><th>Indicator</th><th>Est. Liability/yr</th><th>Source</th></tr></thead>
    <tbody>{comm_rows_html or '<tr><td colspan="6">No commercial audit triggers.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>SaaS Shelfware &amp; Renewal Optimization ({len(report.saas_findings)})</h2>
    <table><thead><tr><th>ID</th><th>Application</th><th>Category</th><th>Purchased</th><th>Inactive &gt; 60d</th><th>Utilization</th><th>Annual Waste</th><th>Renewal</th></tr></thead>
    <tbody>{saas_rows_html or '<tr><td colspan="8">No SaaS manifest supplied.</td></tr>'}</tbody></table>
  </section>
</main>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path


def export_sarif(report: AssessmentReport, path: Path) -> Path:
    """Export OASIS SARIF 2.1.0 for GitHub Code Scanning and CI/CD gating."""
    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
    }
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in report.license_findings:
        if f.license_category == "PERMISSIVE" or f.waived:
            continue
        rule_id = f"OSS-{f.license_category}-{f.spdx_license}"
        rules[rule_id] = {
            "id": rule_id,
            "name": f"LicenseCompliance{f.license_category}",
            "shortDescription": {"text": f"{f.spdx_license} ({f.license_category}) dependency policy finding"},
            "fullDescription": {"text": f.obligation},
            "defaultConfiguration": {"level": level_map.get(f.severity, "warning")},
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {
                    "text": f"{f.package_name}@{f.version} declared under {f.spdx_license} ({f.license_category}). {f.recommended_action}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source_file},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    for cf in report.commercial_findings:
        if cf.waived:
            continue
        rules[cf.rule_id] = {
            "id": cf.rule_id,
            "name": f"CommercialAudit{cf.vendor}",
            "shortDescription": {"text": f"{cf.vendor} {cf.product} commercial audit trigger"},
            "fullDescription": {"text": cf.audit_trigger_summary},
            "defaultConfiguration": {"level": level_map.get(cf.severity, "error")},
        }
        results.append(
            {
                "ruleId": cf.rule_id,
                "level": level_map.get(cf.severity, "error"),
                "message": {
                    "text": f"Matched '{cf.matched_indicator}' ({cf.vendor} {cf.product}). Estimated annual exposure: ${cf.estimated_annual_liability_usd:,.2f}. {cf.recommended_action}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": cf.source_file},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LicenseReady",
                        "version": report.scanner_version,
                        "informationUri": "https://github.com/licenseready/licenseready",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return path


def export_sha256_manifest(artifact_paths: List[Path], manifest_path: Path, assessment_id: str) -> Path:
    """Create a tamper-evident SHA-256 manifest covering every generated evidence pack file."""
    entries = []
    for p in artifact_paths:
        if p.exists() and p.is_file():
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            entries.append(
                {
                    "filename": p.name,
                    "bytes": p.stat().st_size,
                    "sha256": digest,
                }
            )
    payload = {
        "assessment_id": assessment_id,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "artifacts": entries,
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def export_all_artifacts(report: AssessmentReport, output_dir: str | Path) -> Dict[str, str]:
    """Write the complete timestamped Evidence Pack and tamper-evident SHA-256 manifest."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    prefix = f"licenseready-{stamp}"

    json_path = export_json(report, out / f"{prefix}.json")
    cdx_path = export_cyclonedx_lbom(report, out / f"{prefix}.cdx.json")
    csv_path = export_csv(report, out / f"{prefix}.csv")
    xlsx_path = export_xlsx(report, out / f"{prefix}.xlsx")
    html_path = export_html_dashboard(report, out / f"{prefix}.html")
    md_path = export_markdown_brief(report, out / f"{prefix}-board-brief.md")
    sarif_path = export_sarif(report, out / f"{prefix}.sarif.json")

    manifest_path = export_sha256_manifest(
        [json_path, cdx_path, csv_path, xlsx_path, html_path, md_path, sarif_path],
        out / f"{prefix}-manifest.sha256.json",
        report.assessment_id,
    )

    return {
        "json": str(json_path),
        "cyclonedx_lbom": str(cdx_path),
        "csv": str(csv_path),
        "xlsx": str(xlsx_path),
        "html": str(html_path),
        "markdown_brief": str(md_path),
        "sarif": str(sarif_path),
        "sha256_manifest": str(manifest_path),
    }
