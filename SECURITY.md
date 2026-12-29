# LicenseReady Security Policy

## 1. Security Controls Built Into LicenseReady

- **Zero Hardcoded Secrets:** No credentials, API keys, or tokens are embedded in source code or configuration templates.
- **CSV and Excel Formula-Injection Defense (CWE-1236):** All string values exported to CSV and `.xlsx` cells are sanitized by prefixing leading `=`, `+`, `-`, `@`, `\t`, or `\r` characters with a single quote (`'`).
- **XSS Prevention in Offline HTML Reports:** All dynamic values rendered into standalone HTML dashboards are escaped via `html.escape`.
- **Cognito OAuth 2.0 PKCE (S256):** The React portal uses a public SPA client with no client secret and stores short-lived tokens in `sessionStorage` rather than `localStorage`.
- **Least-Privilege S3 + CloudFront OAC:** The CloudFormation stack enforces S3 Block Public Access, AES-256 encryption, and CloudFront Origin Access Control (OAC).
- **Tamper-Evident Evidence Packs:** Every export run generates a SHA-256 manifest so auditors can verify report integrity.
- **Non-Destructive Remediation Governance:** Remediation defaults to dry-run mode. Applying patches requires explicit `--approver` and `--ticket` parameters and creates a pre-change backup with `rollback-manifest.json`.

## 2. Reporting a Vulnerability

Report security issues privately to the repository security maintainers with reproduction steps, affected component paths, and impact assessment. Do not disclose unpatched vulnerabilities in public issue trackers.
