# LicenseReady

Enterprise Software License, Open-Source Copyleft, and Vendor Audit Defense Platform for ITAM, Procurement, Legal Counsel, and M&A Technical Due Diligence.

## 1. Architecture Overview

```mermaid
flowchart LR
    A[Local Repos & SBOMs<br/>package.json, pom.xml, requirements.txt,<br/>go.mod, Dockerfile, CycloneDX/SPDX] --> C[LicenseReady Deterministic Engine]
    B[SaaS & ITAM Asset Manifests<br/>CSV / JSON] --> C
    K[Verified Knowledge Base<br/>SPDX Tiers, Oracle/Broadcom/MS Rules] --> C
    W[Legal Counsel Waivers<br/>exceptions.yaml] --> C

    C --> E1[Evidence Pack Exporters<br/>JSON, CycloneDX 1.6, CSV, 4-Sheet XLSX,<br/>HTML, Markdown Brief, SARIF 2.1.0, SHA-256]
    C --> E2[Safe Remediation Engine<br/>Dry-Run Default, Approval Gate, Rollback]
    C --> E3[MCP Stdio Server<br/>6 JSON-RPC 2.0 Tools]
    C --> E4[React 18 + Vite 6 Portal<br/>S3 + CloudFront OAC + Cognito PKCE]
```

## 2. Minimum Requirements and Prerequisites

- **Python:** 3.10 or higher (`PyYAML>=6.0.1`, `pytest>=8.0.0` for tests).
- **Node.js (optional, for Web Portal):** Node.js 20+ and npm 10+.
- **AWS CLI (optional, for CloudFormation portal deployment):** AWS CLI v2 with permissions for CloudFormation, S3, CloudFront, Cognito, API Gateway, DynamoDB, CloudWatch Logs, and EventBridge.
- **Operating Systems:** Windows (PowerShell 5.1), Linux, macOS, and AWS CloudShell.

## 3. Pre-Flight Verification (Run Before Quickstart)

Verify Python, package installation, and knowledge base integrity before executing scans:

```powershell
# Windows PowerShell 5.1
python --version
python -m pip install -e ".[dev]"
python -m licenseready doctor
python -m licenseready catalog verify
```

If deploying the authenticated AWS portal, verify AWS credentials first:

```bash
aws sts get-caller-identity --output table
```

## 4. Quickstart

### 4.1 Run a Synthetic Enterprise Demo Assessment

```powershell
python -m licenseready demo --employee-count 1200 --output-dir reports
```

### 4.2 Scan a Real Repository and SaaS Asset Manifest

```powershell
python -m licenseready scan --path . --saas-manifest path/to/saas-assets.csv --employee-count 1200 --output-dir reports
```

### 4.3 Compare Two Assessments (Diff / Regression Check)

```powershell
python -m licenseready diff --baseline reports/baseline.json --current reports/current.json
```

### 4.4 Safe Remediation (Dry-Run Default, Approval Gate, Rollback)

```powershell
# Dry-run plan (default, modifies no files)
python -m licenseready remediate --path .

# Approved apply with automatic backup and rollback manifest
python -m licenseready remediate --path . --apply --approver "vp-eng@example.com" --ticket "CHG-1001"

# Rollback from manifest
python -m licenseready remediate --rollback backups/remediation-<timestamp>/rollback-manifest.json
```

### 4.5 Windows PowerShell 5.1 Module

```powershell
Import-Module .\powershell\LicenseReady\LicenseReady.psd1
Test-LicenseReadyHealth
Invoke-LicenseReadyDemo -EmployeeCount 1200 -OutputDir reports
```

### 4.6 Local Web Portal Setup

```powershell
cd amplify-app
npm install
npm run build
npm run dev
```

Configure `amplify-app/.env` from `amplify-app/.env.example` when connecting to an Amazon Cognito User Pool.

### 4.7 Custom Domain (`license.velatrix.io`)

To serve the authenticated portal at `https://license.velatrix.io`, provision a single `*.velatrix.io` ACM certificate in `us-east-1` and deploy with `scripts/deploy-authenticated-app.sh`:

- **Cloudflare DNS (CNAME):** Set `CUSTOM_DOMAIN_NAME="license.velatrix.io"`, `ACM_CERTIFICATE_ARN="arn:aws:acm:us-east-1:<account-id>:certificate/<cert-id>"`, and leave `ROUTE53_HOSTED_ZONE_ID=""`. Add a `CNAME` record for `license` pointing to the `CloudFrontCnameTarget` stack output (DNS only / gray cloud).
- **Route 53 (Alias):** Set `ROUTE53_HOSTED_ZONE_ID="<hosted-zone-id>"` in addition to `CUSTOM_DOMAIN_NAME` and `ACM_CERTIFICATE_ARN` so CloudFormation creates the Route 53 `A` Alias record automatically.

See [DEPLOYMENT.md](DEPLOYMENT.md) for full parameter details.

## 5. GitHub Actions CI/CD Integration

Use the included composite `action.yml` to enforce shift-left copyleft and commercial runtime gates and upload SARIF 2.1.0 results to GitHub Code Scanning.

## 6. MCP Server Integration

Start the JSON-RPC 2.0 stdio MCP server:

```powershell
python mcp-server/server.py
```

Exposed tools: `scan_licenses_and_assets`, `run_demo_license_audit`, `get_audit_defense_summary`, `get_migration_playbook`, `compare_license_scans`, `verify_knowledge_base`.

## 7. Cleanup and Teardown

### 7.1 Local Artifacts

```powershell
Remove-Item -Recurse -Force reports, backups -ErrorAction SilentlyContinue
```

### 7.2 AWS CloudFormation Stack

```bash
./scripts/teardown.sh
```

## 8. License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
