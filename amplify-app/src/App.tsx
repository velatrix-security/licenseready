import React, { useEffect, useMemo, useState } from "react";
import {
  AuthSession,
  completeCognitoCallbackIfPresent,
  isCognitoConfigured,
  signOutCognito,
  startCognitoLogin,
} from "./auth/cognitoAuth";
import { AssessmentReport } from "./types";

type TabId =
  | "overview"
  | "oss"
  | "commercial"
  | "saas"
  | "playbooks"
  | "trends"
  | "reports";

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "oss", label: "OSS & SBOM Risks" },
  { id: "commercial", label: "Commercial Audit Exposure" },
  { id: "saas", label: "SaaS Shelfware" },
  { id: "playbooks", label: "Playbooks & ROI" },
  { id: "trends", label: "Trends & Diff" },
  { id: "reports", label: "Reports" },
];

function fmtUsd(val: number): string {
  return `$${val.toLocaleString("en-US", { maximumFractionDigits: 0 })}`;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [report, setReport] = useState<AssessmentReport | null>(null);
  const [baselineReport, setBaselineReport] = useState<AssessmentReport | null>(null);
  const [session, setSession] = useState<AuthSession | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [ossFilter, setOssFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const cognitoEnabled = isCognitoConfigured();

  useEffect(() => {
    if (cognitoEnabled) {
      completeCognitoCallbackIfPresent()
        .then((s) => setSession(s))
        .catch((err: Error) => setAuthError(err.message));
    }
    fetch("/demo-assessment.json")
      .then((res) => (res.ok ? res.json() : null))
      .then((data: AssessmentReport | null) => {
        if (data) setReport(data);
      })
      .catch(() => {
        // User can upload a local LicenseReady JSON assessment directly
      });
  }, [cognitoEnabled]);

  const handleUploadJson = (
    e: React.ChangeEvent<HTMLInputElement>,
    target: "current" | "baseline"
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as AssessmentReport;
        if (target === "current") setReport(parsed);
        else setBaselineReport(parsed);
      } catch {
        alert("Invalid LicenseReady JSON report file.");
      }
    };
    reader.readAsText(file);
  };

  const filteredOss = useMemo(() => {
    if (!report) return [];
    return report.license_findings.filter((f) => {
      if (ossFilter !== "ALL" && f.license_category !== ossFilter) return false;
      if (
        searchQuery &&
        !`${f.package_name} ${f.spdx_license} ${f.source_file}`
          .toLowerCase()
          .includes(searchQuery.toLowerCase())
      ) {
        return false;
      }
      return true;
    });
  }, [report, ossFilter, searchQuery]);

  const downloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${report.assessment_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (cognitoEnabled && !session) {
    return (
      <div className="container" style={{ maxWidth: 520, marginTop: 80 }}>
        <div className="card">
          <h1 style={{ marginTop: 0 }}>LicenseReady Enterprise Portal</h1>
          <p style={{ color: "#94a3b8" }}>
            Sign in with Amazon Cognito (OAuth 2.0 PKCE) to access ITAM, M&amp;A Due
            Diligence, and Vendor Audit Defense dashboards.
          </p>
          {authError && <p style={{ color: "#fca5a5" }}>{authError}</p>}
          <button className="btn" onClick={() => startCognitoLogin()}>
            Sign in with Amazon Cognito
          </button>
        </div>
      </div>
    );
  }

  return (
    <div>
      <header className="topbar">
        <div className="brand">
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <h1>LicenseReady Audit Defense Portal</h1>
            <a
              href="https://velatrix.io"
              target="_blank"
              rel="noopener noreferrer"
              style={{
                fontSize: 11,
                color: "#94a3b8",
                textDecoration: "none",
                border: "1px solid #2a3b5c",
                borderRadius: 999,
                padding: "2px 8px",
              }}
            >
              Velatrix Suite | license.velatrix.io
            </a>
          </div>
          <p>
            Software License Compliance, Open-Source Copyleft M&amp;A Due Diligence &amp;
            SaaS Shelfware Optimization
          </p>
        </div>
        <div className="topbar-actions">
          <label className="btn-secondary">
            Load Assessment JSON
            <input
              type="file"
              accept=".json"
              style={{ display: "none" }}
              onChange={(e) => handleUploadJson(e, "current")}
            />
          </label>
          {session && (
            <>
              <span style={{ fontSize: 12, color: "#94a3b8" }}>
                {session.email} ({session.isAdmin ? "LicenseAdmins" : "LicenseViewers"})
              </span>
              <button className="btn-secondary" onClick={() => signOutCognito()}>
                Sign Out
              </button>
            </>
          )}
        </div>
      </header>

      <nav className="tabs">
        {TABS.map((t) => (
          <button
            key={t.id}
            className={`tab ${activeTab === t.id ? "active" : ""}`}
            onClick={() => setActiveTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </nav>

      <main className="container">
        {!report ? (
          <div className="card">
            <h2>No Assessment Loaded</h2>
            <p style={{ color: "#94a3b8" }}>
              Run <code>python -m licenseready demo</code> or{" "}
              <code>python -m licenseready scan --path .</code> and upload the generated JSON
              file using the button above.
            </p>
          </div>
        ) : (
          <>
            {activeTab === "overview" && (
              <div>
                <div className="kpi-grid">
                  <div className="card">
                    <div className="kpi-label">M&amp;A Deal-Risk Score</div>
                    <div className="kpi-value">
                      {report.summary.ma_deal_risk_score} / 100
                    </div>
                    <div className="kpi-sub">
                      Rating: {report.summary.ma_readiness_rating}
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">Active M&amp;A Blockers</div>
                    <div className="kpi-value" style={{ color: "#f87171" }}>
                      {report.summary.active_ma_blockers}
                    </div>
                    <div className="kpi-sub">
                      Strong Copyleft: {report.summary.strong_copyleft_count} | Unknown:{" "}
                      {report.summary.unknown_license_count}
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">Commercial Audit Exposure</div>
                    <div className="kpi-value" style={{ color: "#fb923c" }}>
                      {fmtUsd(report.summary.commercial_audit_exposure_usd)}/yr
                    </div>
                    <div className="kpi-sub">
                      Oracle Java SE: {fmtUsd(report.summary.oracle_java_exposure_usd)}/yr
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">SaaS Shelfware Waste</div>
                    <div className="kpi-value" style={{ color: "#facc15" }}>
                      {fmtUsd(report.summary.saas_annual_waste_usd)}/yr
                    </div>
                    <div className="kpi-sub">
                      Total SaaS Spend: {fmtUsd(report.summary.total_saas_annual_spend_usd)}/yr
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">Total Addressable Impact</div>
                    <div className="kpi-value" style={{ color: "#4ade80" }}>
                      {fmtUsd(report.summary.total_addressable_financial_impact_usd)}/yr
                    </div>
                    <div className="kpi-sub">
                      OpenJDK Year-1 ROI: {report.summary.openjdk_roi_pct.toFixed(1)}%
                    </div>
                  </div>
                </div>

                <div className="card">
                  <h2 style={{ marginTop: 0 }}>Four-Wave Remediation Roadmap</h2>
                  <div className="grid-2">
                    {report.summary.remediation_waves.map((w) => (
                      <div
                        key={w.wave_number}
                        style={{
                          background: "#0b1220",
                          border: "1px solid #2a3b5c",
                          borderRadius: 8,
                          padding: 16,
                        }}
                      >
                        <div style={{ fontWeight: 700, color: "#38bdf8" }}>
                          {w.name}
                        </div>
                        <div style={{ fontSize: 12, color: "#94a3b8", margin: "4px 0 8px" }}>
                          {w.timeframe} | Owner: {w.owner} | Impact:{" "}
                          {fmtUsd(w.estimated_financial_impact_usd)}
                        </div>
                        <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                          {w.actions.map((a, idx) => (
                            <li key={idx} style={{ marginBottom: 4 }}>
                              {a}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {activeTab === "oss" && (
              <div className="card">
                <h2 style={{ marginTop: 0 }}>
                  Open-Source &amp; SBOM License Findings ({filteredOss.length})
                </h2>
                <div className="filter-bar">
                  <input
                    type="text"
                    placeholder="Filter by package, SPDX, or file..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  <select
                    value={ossFilter}
                    onChange={(e) => setOssFilter(e.target.value)}
                  >
                    <option value="ALL">All Categories</option>
                    <option value="STRONG_COPYLEFT">Strong Copyleft</option>
                    <option value="WEAK_COPYLEFT">Weak Copyleft</option>
                    <option value="UNKNOWN">Unknown / Unlicensed</option>
                    <option value="PERMISSIVE">Permissive</option>
                  </select>
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Package</th>
                      <th>Ecosystem</th>
                      <th>SPDX</th>
                      <th>Category</th>
                      <th>Severity</th>
                      <th>M&amp;A Blocker</th>
                      <th>Source</th>
                      <th>Suggested Replacement</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredOss.map((f) => (
                      <tr key={f.finding_id}>
                        <td>{f.finding_id}</td>
                        <td>
                          <code>
                            {f.package_name}@{f.version}
                          </code>
                        </td>
                        <td>{f.ecosystem}</td>
                        <td>{f.spdx_license}</td>
                        <td>{f.license_category}</td>
                        <td>
                          <span className={`badge ${f.severity.toLowerCase()}`}>
                            {f.severity}
                          </span>
                        </td>
                        <td>{f.ma_blocker ? (f.waived ? "Waived" : "Yes") : "No"}</td>
                        <td>{f.source_file}</td>
                        <td>{f.suggested_replacement || "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {activeTab === "commercial" && (
              <div className="card">
                <h2 style={{ marginTop: 0 }}>
                  Commercial Vendor Audit Exposure ({report.commercial_findings.length})
                </h2>
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Vendor</th>
                      <th>Product</th>
                      <th>Model</th>
                      <th>Indicator</th>
                      <th>Est. Annual Liability</th>
                      <th>Source</th>
                      <th>Playbook</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.commercial_findings.map((c) => (
                      <tr key={c.finding_id}>
                        <td>{c.finding_id}</td>
                        <td>{c.vendor}</td>
                        <td>{c.product}</td>
                        <td>{c.pricing_model}</td>
                        <td>
                          <code>{c.matched_indicator}</code>
                        </td>
                        <td>{fmtUsd(c.estimated_annual_liability_usd)}</td>
                        <td>{c.source_file}</td>
                        <td>
                          <code>{c.remediation_playbook_id}</code>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {activeTab === "saas" && (
              <div className="card">
                <h2 style={{ marginTop: 0 }}>
                  SaaS Shelfware &amp; Renewal Optimization ({report.saas_findings.length})
                </h2>
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Application</th>
                      <th>Category</th>
                      <th>Purchased</th>
                      <th>Active</th>
                      <th>Inactive &gt; 60d</th>
                      <th>Utilization</th>
                      <th>Annual Waste</th>
                      <th>Renewal</th>
                      <th>Severity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.saas_findings.map((s) => (
                      <tr key={s.finding_id}>
                        <td>{s.finding_id}</td>
                        <td>{s.application_name}</td>
                        <td>{s.category}</td>
                        <td>{s.purchased_seats}</td>
                        <td>{s.active_seats}</td>
                        <td>{s.inactive_seats_gt_60d}</td>
                        <td>{s.utilization_pct.toFixed(1)}%</td>
                        <td>{fmtUsd(s.estimated_annual_waste_usd)}</td>
                        <td>{s.days_to_renewal}d</td>
                        <td>
                          <span className={`badge ${s.severity.toLowerCase()}`}>
                            {s.severity}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {activeTab === "playbooks" && (
              <div>
                <div className="kpi-grid">
                  <div className="card">
                    <div className="kpi-label">Oracle Java Exposure</div>
                    <div className="kpi-value">
                      {fmtUsd(report.summary.oracle_java_exposure_usd)}/yr
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">OpenJDK Migration Cost</div>
                    <div className="kpi-value">
                      {fmtUsd(report.summary.openjdk_migration_cost_usd)}
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">Year-1 Net Savings</div>
                    <div className="kpi-value" style={{ color: "#4ade80" }}>
                      {fmtUsd(report.summary.openjdk_annual_net_savings_usd)}
                    </div>
                  </div>
                  <div className="card">
                    <div className="kpi-label">OpenJDK Migration ROI</div>
                    <div className="kpi-value" style={{ color: "#4ade80" }}>
                      {report.summary.openjdk_roi_pct.toFixed(1)}%
                    </div>
                  </div>
                </div>
                <div className="grid-2">
                  {report.playbooks.map((pb) => (
                    <div className="card" key={pb.playbook_id}>
                      <div style={{ fontSize: 12, color: "#38bdf8" }}>{pb.playbook_id}</div>
                      <h3 style={{ margin: "4px 0 6px" }}>{pb.title}</h3>
                      <div style={{ fontSize: 12, color: "#94a3b8", marginBottom: 10 }}>
                        Owner: {pb.owner} | Estimated Effort: {pb.estimated_effort_days} days
                      </div>
                      <ol style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                        {pb.steps.map((st, idx) => (
                          <li key={idx} style={{ marginBottom: 6 }}>
                            {st}
                          </li>
                        ))}
                      </ol>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {activeTab === "trends" && (
              <div className="card">
                <h2 style={{ marginTop: 0 }}>Baseline vs. Current Assessment Diff</h2>
                <p style={{ color: "#94a3b8", fontSize: 13 }}>
                  Upload a previous LicenseReady assessment JSON to compare M&amp;A deal-risk
                  score, commercial audit exposure, and SaaS shelfware deltas.
                </p>
                <label className="btn-secondary" style={{ display: "inline-block", marginBottom: 16 }}>
                  Load Baseline JSON
                  <input
                    type="file"
                    accept=".json"
                    style={{ display: "none" }}
                    onChange={(e) => handleUploadJson(e, "baseline")}
                  />
                </label>
                {baselineReport ? (
                  <div className="kpi-grid">
                    <div className="card">
                      <div className="kpi-label">M&amp;A Risk Score Delta</div>
                      <div className="kpi-value">
                        {report.summary.ma_deal_risk_score -
                          baselineReport.summary.ma_deal_risk_score}
                      </div>
                    </div>
                    <div className="card">
                      <div className="kpi-label">Commercial Exposure Delta</div>
                      <div className="kpi-value">
                        {fmtUsd(
                          report.summary.commercial_audit_exposure_usd -
                            baselineReport.summary.commercial_audit_exposure_usd
                        )}
                      </div>
                    </div>
                    <div className="card">
                      <div className="kpi-label">SaaS Waste Delta</div>
                      <div className="kpi-value">
                        {fmtUsd(
                          report.summary.saas_annual_waste_usd -
                            baselineReport.summary.saas_annual_waste_usd
                        )}
                      </div>
                    </div>
                  </div>
                ) : (
                  <p style={{ color: "#94a3b8" }}>
                    Current Assessment: <code>{report.assessment_id}</code> (
                    {report.generated_at_utc}). Load a baseline JSON to view deltas.
                  </p>
                )}
              </div>
            )}

            {activeTab === "reports" && (
              <div className="card">
                <h2 style={{ marginTop: 0 }}>Evidence Pack &amp; Export Controls</h2>
                <p style={{ color: "#94a3b8", fontSize: 13 }}>
                  Assessment ID: <code>{report.assessment_id}</code> | Mode:{" "}
                  <code>{report.mode}</code> | Scanned Files: {report.scanned_files.length}
                </p>
                <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 18 }}>
                  <button className="btn" onClick={downloadJson}>
                    Download Assessment JSON
                  </button>
                </div>
                <h3>CLI Evidence Pack Generation</h3>
                <p style={{ fontSize: 13, color: "#94a3b8" }}>
                  Generate the full 8-artifact Evidence Pack (JSON, CycloneDX 1.6 LBOM,
                  formula-safe CSV, 4-sheet XLSX, offline HTML, Markdown CFO/GC Board Brief,
                  SARIF 2.1.0, and SHA-256 tamper-evident manifest):
                </p>
                <pre
                  style={{
                    background: "#0b1220",
                    padding: 14,
                    borderRadius: 8,
                    overflowX: "auto",
                    fontSize: 12,
                  }}
                >
{`python -m licenseready scan --path . --saas-manifest saas-assets.csv --employee-count ${report.employee_count} --output-dir reports`}
                </pre>
              </div>
            )}
          </>
        )}
      </main>

      <footer
        style={{
          borderTop: "1px solid #2a3b5c",
          padding: "14px 28px",
          fontSize: 12,
          color: "#94a3b8",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 8,
        }}
      >
        <span>LicenseReady (license.velatrix.io)</span>
        <a
          href="https://velatrix.io"
          target="_blank"
          rel="noopener noreferrer"
          style={{ color: "#38bdf8", textDecoration: "none" }}
        >
          velatrix.io
        </a>
      </footer>
    </div>
  );
}
