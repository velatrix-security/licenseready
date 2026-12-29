"""Knowledge base loader, verifier, and deterministic rule lookup for LicenseReady."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_KB_PATH = Path(__file__).resolve().parent.parent / "knowledge" / "license_knowledge_base.json"


class KnowledgeBase:
    """Verified SPDX license, commercial vendor audit, and SaaS optimization catalog."""

    def __init__(self, data: Dict[str, Any], path: Path) -> None:
        self.data = data
        self.path = path
        self.spdx_licenses: Dict[str, Dict[str, Any]] = data.get("spdx_licenses", {})
        self.known_package_licenses: Dict[str, str] = {
            k.lower(): v for k, v in data.get("known_package_licenses", {}).items()
        }
        self.permissive_replacements: Dict[str, str] = {
            k.lower(): v for k, v in data.get("permissive_replacements", {}).items()
        }
        self.commercial_audit_rules: List[Dict[str, Any]] = data.get("commercial_audit_rules", [])
        self.saas_thresholds: Dict[str, Any] = data.get("saas_optimization_thresholds", {})
        self.playbooks: List[Dict[str, Any]] = data.get("playbooks", [])

    def classify_spdx(self, raw_license: Optional[str]) -> Tuple[str, Dict[str, Any]]:
        """Classify an SPDX license string or compound expression deterministically."""
        if not raw_license or not str(raw_license).strip():
            return "UNKNOWN", self.spdx_licenses["UNKNOWN"]

        cleaned = str(raw_license).strip()
        if cleaned in self.spdx_licenses:
            return cleaned, self.spdx_licenses[cleaned]

        # Case-insensitive exact match
        lower_map = {k.lower(): k for k in self.spdx_licenses}
        if cleaned.lower() in lower_map:
            canonical = lower_map[cleaned.lower()]
            return canonical, self.spdx_licenses[canonical]

        # Compound expressions like "MIT OR GPL-3.0" or "(Apache-2.0 AND LGPL-2.1)"
        # For OR expressions, pick least restrictive; for AND expressions, pick most restrictive.
        upper = cleaned.upper()
        tokens = [
            tok.strip("() ")
            for tok in cleaned.replace("(", " ").replace(")", " ").replace(" AND ", "|").replace(" OR ", "|").split("|")
            if tok.strip("() ")
        ]
        matched: List[Tuple[str, Dict[str, Any]]] = []
        for tok in tokens:
            if tok.lower() in lower_map:
                canonical = lower_map[tok.lower()]
                matched.append((canonical, self.spdx_licenses[canonical]))

        if matched:
            rank = {"STRONG_COPYLEFT": 4, "UNKNOWN": 3, "WEAK_COPYLEFT": 2, "PERMISSIVE": 1}
            if " OR " in upper and " AND " not in upper:
                best = min(matched, key=lambda item: rank.get(item[1]["category"], 3))
                return best
            worst = max(matched, key=lambda item: rank.get(item[1]["category"], 3))
            return worst

        # Substring fallbacks for common non-canonical declarations
        if "AGPL" in upper:
            return "AGPL-3.0", self.spdx_licenses["AGPL-3.0"]
        if "SSPL" in upper:
            return "SSPL-1.0", self.spdx_licenses["SSPL-1.0"]
        if "LGPL" in upper:
            return "LGPL-2.1", self.spdx_licenses["LGPL-2.1"]
        if "GPL-3" in upper or "GPLV3" in upper:
            return "GPL-3.0", self.spdx_licenses["GPL-3.0"]
        if "GPL-2" in upper or "GPLV2" in upper:
            return "GPL-2.0", self.spdx_licenses["GPL-2.0"]
        if "MPL" in upper:
            return "MPL-2.0", self.spdx_licenses["MPL-2.0"]
        if "EPL" in upper:
            return "EPL-2.0", self.spdx_licenses["EPL-2.0"]
        if "APACHE" in upper:
            return "Apache-2.0", self.spdx_licenses["Apache-2.0"]
        if "BSD-3" in upper:
            return "BSD-3-Clause", self.spdx_licenses["BSD-3-Clause"]
        if "BSD" in upper:
            return "BSD-2-Clause", self.spdx_licenses["BSD-2-Clause"]
        if "MIT" in upper:
            return "MIT", self.spdx_licenses["MIT"]
        if "ISC" in upper:
            return "ISC", self.spdx_licenses["ISC"]

        return "UNKNOWN", self.spdx_licenses["UNKNOWN"]

    def lookup_package_license(self, package_name: str) -> Optional[str]:
        """Lookup a known package license by exact or normalized name."""
        key = package_name.strip().lower()
        if key in self.known_package_licenses:
            return self.known_package_licenses[key]
        short = key.split("/")[-1].split(":")[-1]
        return self.known_package_licenses.get(short)

    def lookup_replacement(self, package_name: str) -> Optional[str]:
        """Return vetted permissive replacement for a known copyleft package."""
        key = package_name.strip().lower()
        if key in self.permissive_replacements:
            return self.permissive_replacements[key]
        short = key.split("/")[-1].split(":")[-1]
        return self.permissive_replacements.get(short)

    def get_playbook(self, playbook_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a remediation playbook by ID."""
        for pb in self.playbooks:
            if pb.get("playbook_id") == playbook_id:
                return pb
        return None

    def estimate_oracle_java_annual_liability(self, employee_count: int) -> float:
        """Compute annual Oracle Java SE Universal Subscription liability based on employee tiers."""
        count = max(1, int(employee_count))
        oracle_rule = next(
            (r for r in self.commercial_audit_rules if r["rule_id"] == "COMM-ORACLE-JAVA-SE"),
            None,
        )
        rate = 15.0
        if oracle_rule:
            for tier in oracle_rule.get("tier_schedule", []):
                if count <= int(tier["max_employees"]):
                    rate = float(tier["usd_per_employee_month"])
                    break
        return round(count * rate * 12.0, 2)


def load_knowledge_base(kb_path: Optional[Path] = None) -> KnowledgeBase:
    """Load the verified JSON knowledge base from disk."""
    target = Path(kb_path) if kb_path else DEFAULT_KB_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return KnowledgeBase(data=data, path=target)


def verify_knowledge_base(kb_path: Optional[Path] = None) -> Dict[str, Any]:
    """Validate knowledge base schema integrity, required SPDX entries, commercial rules, and hash."""
    target = Path(kb_path) if kb_path else DEFAULT_KB_PATH
    errors: List[str] = []

    if not target.exists():
        return {
            "valid": False,
            "path": str(target),
            "errors": [f"Knowledge base file not found: {target}"],
        }

    raw_bytes = target.read_bytes()
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        return {
            "valid": False,
            "path": str(target),
            "sha256": sha256_hash,
            "errors": [f"Invalid JSON: {exc}"],
        }

    for required_key in (
        "schema_version",
        "last_verified",
        "spdx_licenses",
        "commercial_audit_rules",
        "saas_optimization_thresholds",
        "playbooks",
    ):
        if required_key not in data:
            errors.append(f"Missing required top-level key: {required_key}")

    required_spdx = [
        "GPL-2.0",
        "GPL-3.0",
        "AGPL-3.0",
        "SSPL-1.0",
        "LGPL-2.1",
        "LGPL-3.0",
        "MPL-2.0",
        "EPL-2.0",
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "UNKNOWN",
    ]
    spdx_map = data.get("spdx_licenses", {})
    for spdx_id in required_spdx:
        if spdx_id not in spdx_map:
            errors.append(f"Missing required SPDX license entry: {spdx_id}")

    required_rules = {"COMM-ORACLE-JAVA-SE", "COMM-BROADCOM-VMWARE", "COMM-MICROSOFT-SQL-WIN"}
    found_rules = {r.get("rule_id") for r in data.get("commercial_audit_rules", [])}
    missing_rules = required_rules - found_rules
    if missing_rules:
        errors.append(f"Missing commercial audit rules: {sorted(missing_rules)}")

    return {
        "valid": len(errors) == 0,
        "path": str(target),
        "schema_version": data.get("schema_version"),
        "last_verified": data.get("last_verified"),
        "sha256": sha256_hash,
        "spdx_license_count": len(spdx_map),
        "commercial_rule_count": len(data.get("commercial_audit_rules", [])),
        "playbook_count": len(data.get("playbooks", [])),
        "errors": errors,
    }
