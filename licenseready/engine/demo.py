"""Synthetic enterprise repository and SaaS portfolio generator for `--demo` mode."""

from __future__ import annotations

import csv
import json
import tempfile
from pathlib import Path
from typing import Optional

from licenseready.engine.analyzer import scan_repository_and_assets
from licenseready.models import AssessmentReport


def _materialize_demo_workspace(base_dir: Path) -> tuple[Path, Path]:
    """Create a realistic synthetic enterprise repo and SaaS asset CSV in a temporary directory."""
    repo_dir = base_dir / "enterprise-demo-repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    # 1. Node.js service with permissive + unknown/copyleft packages
    (repo_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "billing-portal-web",
                "version": "2.4.0",
                "license": "Apache-2.0",
                "dependencies": {
                    "react": "^18.3.1",
                    "express": "^4.19.2",
                    "lodash": "^4.17.21",
                    "mongodb-server": "^7.0.5",
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 2. Python analytics service with AGPL-3.0 (pymupdf) and LGPL-2.1 (chardet)
    (repo_dir / "requirements.txt").write_text(
        "\n".join(
            [
                "fastapi==0.115.0",
                "requests==2.32.3",
                "pymupdf==1.24.10",
                "chardet==5.2.0",
                "pyodbc==5.1.0",
                "internal-proprietary-helper==1.0.0 # license: UNKNOWN",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 3. Java Maven service with AGPL iText7, GPL MySQL connector, and Oracle JDBC
    (repo_dir / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.enterprise</groupId>
  <artifactId>invoice-engine</artifactId>
  <version>3.1.0</version>
  <dependencies>
    <dependency>
      <groupId>com.itextpdf</groupId>
      <artifactId>itext7-core</artifactId>
      <version>8.0.4</version>
    </dependency>
    <dependency>
      <groupId>mysql</groupId>
      <artifactId>mysql-connector-java</artifactId>
      <version>8.0.33</version>
    </dependency>
    <dependency>
      <groupId>org.hibernate</groupId>
      <artifactId>hibernate-core</artifactId>
      <version>6.4.4.Final</version>
    </dependency>
    <dependency>
      <groupId>com.oracle.database.jdbc</groupId>
      <artifactId>ojdbc11</artifactId>
      <version>23.3.0.23.09</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    # 4. Dockerfile triggering Oracle Java SE and Microsoft SQL Server indicators
    (repo_dir / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM container-registry.oracle.com/java/jdk:21-oraclelinux8",
                "WORKDIR /app",
                "COPY target/invoice-engine.jar /app/app.jar",
                'ENTRYPOINT ["java", "-jar", "/app/app.jar"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (repo_dir / "Dockerfile.db").write_text(
        "FROM mcr.microsoft.com/mssql/server:2022-latest\nENV ACCEPT_EULA=Y\n",
        encoding="utf-8",
    )

    # 5. Terraform file referencing VMware vSphere infrastructure
    (repo_dir / "vmware-cluster.tf").write_text(
        'provider "vsphere" {\n  user = var.vsphere_user\n  vsphere_server = var.vcenter_host\n}\n',
        encoding="utf-8",
    )

    # 6. CycloneDX SBOM JSON
    (repo_dir / "service-sbom.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "redis-stack",
                        "version": "7.2.0",
                        "licenses": [{"license": {"id": "SSPL-1.0"}}],
                    },
                    {
                        "type": "library",
                        "name": "certifi",
                        "version": "2024.8.30",
                        "licenses": [{"license": {"id": "MPL-2.0"}}],
                    },
                    {
                        "type": "library",
                        "name": "slf4j-api",
                        "version": "2.0.16",
                        "licenses": [{"license": {"id": "MIT"}}],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 7. SaaS / ITAM Portfolio CSV
    saas_csv = base_dir / "saas-itam-portfolio.csv"
    rows = [
        {
            "vendor": "Salesforce",
            "application_name": "Salesforce Sales Cloud Enterprise",
            "category": "CRM",
            "purchased_seats": 450,
            "active_seats": 320,
            "inactive_seats_gt_60d": 130,
            "unit_annual_cost_usd": 1980,
            "days_to_renewal": 42,
            "auto_renewal_notice_days": 30,
        },
        {
            "vendor": "Atlassian",
            "application_name": "Jira Software Enterprise",
            "category": "Project Management",
            "purchased_seats": 600,
            "active_seats": 470,
            "inactive_seats_gt_60d": 130,
            "unit_annual_cost_usd": 192,
            "days_to_renewal": 95,
            "auto_renewal_notice_days": 30,
        },
        {
            "vendor": "Asana",
            "application_name": "Asana Business",
            "category": "Project Management",
            "purchased_seats": 220,
            "active_seats": 115,
            "inactive_seats_gt_60d": 105,
            "unit_annual_cost_usd": 300,
            "days_to_renewal": 35,
            "auto_renewal_notice_days": 30,
        },
        {
            "vendor": "Zoom",
            "application_name": "Zoom Workplace Pro",
            "category": "Video Conferencing",
            "purchased_seats": 1200,
            "active_seats": 740,
            "inactive_seats_gt_60d": 460,
            "unit_annual_cost_usd": 180,
            "days_to_renewal": 55,
            "auto_renewal_notice_days": 45,
        },
        {
            "vendor": "Cisco",
            "application_name": "Webex Suite",
            "category": "Video Conferencing",
            "purchased_seats": 400,
            "active_seats": 180,
            "inactive_seats_gt_60d": 220,
            "unit_annual_cost_usd": 165,
            "days_to_renewal": 120,
            "auto_renewal_notice_days": 30,
        },
        {
            "vendor": "Datadog",
            "application_name": "Datadog APM & Logs",
            "category": "Observability",
            "purchased_seats": 180,
            "active_seats": 152,
            "inactive_seats_gt_60d": 28,
            "unit_annual_cost_usd": 420,
            "days_to_renewal": 150,
            "auto_renewal_notice_days": 30,
        },
    ]
    with saas_csv.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    return repo_dir, saas_csv


def generate_demo_assessment(
    employee_count: int = 1200,
    exceptions_path: Optional[str | Path] = None,
) -> AssessmentReport:
    """Run the real deterministic analyzer on a synthetic enterprise demo workspace."""
    with tempfile.TemporaryDirectory(prefix="licenseready_demo_") as tmp:
        repo_dir, saas_csv = _materialize_demo_workspace(Path(tmp))
        report = scan_repository_and_assets(
            target_path=repo_dir,
            saas_manifest_path=saas_csv,
            employee_count=employee_count,
            exceptions_path=exceptions_path,
        )
        report.mode = "DEMO"
        report.target_path = "demo://enterprise-demo-repo"
        report.saas_manifest_path = "demo://saas-itam-portfolio.csv"
        return report
