# LicenseReady Architecture

## 1. Design Principles

1. **Deterministic Analysis:** All SPDX classifications, commercial runtime audit triggers, and SaaS shelfware calculations derive from the versioned, SHA-256 verified `knowledge/license_knowledge_base.json` catalog. No LLM hallucination is involved in compliance scoring.
2. **Zero External SaaS Egress:** Scanning, reporting, and remediation run locally or within your own AWS account.
3. **Non-Destructive by Default:** Remediation defaults to dry-run mode. Apply mode enforces mandatory `--approver` and `--ticket` metadata, backs up original files, and emits a `rollback-manifest.json`.
4. **Tamper-Evident Audit Defense:** Every Evidence Pack run emits a timestamped SHA-256 manifest covering all 7 generated artifacts.

## 2. Core Components

- `knowledge/license_knowledge_base.json`: SPDX risk tiers, known package licenses, permissive replacements, Oracle/Broadcom/Microsoft audit rules, SaaS thresholds, and remediation playbooks.
- `licenseready/engine/analyzer.py`: Parses `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `pom.xml`, `go.mod`, `Dockerfile`, CycloneDX/SPDX SBOM JSON files, and SaaS CSV/JSON manifests.
- `licenseready/engine/risk_and_roi.py`: Calculates M&A Deal-Risk Score (0-100), Oracle Java SE employee-metric exposure, OpenJDK migration ROI, SaaS shelfware waste, and the 4-wave remediation roadmap.
- `licenseready/engine/exceptions.py`: Enforces Legal Counsel waivers with expiry date and metadata validation.
- `licenseready/engine/exporters.py`: Generates JSON, CycloneDX 1.6 LBOM, formula-safe CSV, zero-dependency 4-sheet OOXML `.xlsx`, offline HTML dashboard, Markdown CFO/GC Board Brief, OASIS SARIF 2.1.0, and SHA-256 manifest.
- `mcp-server/server.py`: JSON-RPC 2.0 stdio server for AI agent integration.
- `amplify-app/`: React 18 + TypeScript + Vite 6 enterprise portal with Amazon Cognito OAuth 2.0 PKCE authentication.
- `infrastructure/cloudformation/platform-stack.yaml`: S3 + CloudFront OAC + Cognito User Pool (`LicenseAdmins`/`LicenseViewers`) + HTTP API Gateway JWT authorizer + configurable CloudWatch Logs group + DynamoDB trends table + EventBridge scheduled rule.

## 3. Data Flow

```mermaid
sequenceDiagram
    participant User as ITAM / Legal / CI
    participant CLI as licenseready CLI
    participant KB as Knowledge Base
    participant Exp as Exporters
    participant Portal as React Portal (Cognito PKCE)

    User->>CLI: scan --path . --saas-manifest assets.csv
    CLI->>KB: Verify schema and load rules
    CLI->>CLI: Parse manifests, Dockerfiles, SBOMs, SaaS CSV
    CLI->>CLI: Apply Legal Counsel waivers & compute ROI
    CLI->>Exp: Write 8-file timestamped Evidence Pack
    Exp-->>User: JSON, CycloneDX, CSV, XLSX, HTML, MD, SARIF, SHA-256
    User->>Portal: Upload JSON or view CloudFront portal
```
