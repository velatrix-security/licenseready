"""Core data models for LicenseReady assessments, findings, waivers, and remediation plans."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


@dataclass
class LicenseFinding:
    """Open-source or third-party dependency license compliance finding."""

    finding_id: str
    package_name: str
    version: str
    ecosystem: str
    spdx_license: str
    license_category: str  # STRONG_COPYLEFT, WEAK_COPYLEFT, PERMISSIVE, UNKNOWN
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    ma_blocker: bool
    source_file: str
    obligation: str
    recommended_action: str
    suggested_replacement: Optional[str] = None
    waived: bool = False
    waiver_id: Optional[str] = None
    waiver_status: Optional[str] = None
    waiver_expires_on: Optional[str] = None
    waiver_approver: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CommercialExposureFinding:
    """Commercial vendor runtime or infrastructure licensing audit trigger."""

    finding_id: str
    rule_id: str
    vendor: str
    product: str
    severity: str
    pricing_model: str
    source_file: str
    matched_indicator: str
    estimated_annual_liability_usd: float
    audit_trigger_summary: str
    remediation_playbook_id: str
    recommended_action: str
    waived: bool = False
    waiver_id: Optional[str] = None
    waiver_status: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SaaSShelfwareFinding:
    """SaaS seat waste, overlapping tool, or renewal notice risk."""

    finding_id: str
    vendor: str
    application_name: str
    category: str
    purchased_seats: int
    active_seats: int
    inactive_seats_gt_60d: int
    unit_annual_cost_usd: float
    total_annual_spend_usd: float
    estimated_annual_waste_usd: float
    utilization_pct: float
    days_to_renewal: int
    auto_renewal_notice_days: int
    severity: str
    issue_types: List[str] = field(default_factory=list)
    recommended_action: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WaiverException:
    """Audited Legal Counsel license or commercial waiver exception."""

    waiver_id: str
    target_id: str  # package name, finding_id, or rule_id
    reason: str
    approver: str
    ticket: str
    expires_on: str  # YYYY-MM-DD
    scope: str = "ALL"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationWave:
    """One wave in the 4-wave enterprise remediation roadmap."""

    wave_number: int
    name: str
    timeframe: str
    focus: str
    owner: str
    finding_count: int
    estimated_financial_impact_usd: float
    actions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RiskAndRoiSummary:
    """Executive financial exposure, M&A risk score, and ROI projections."""

    ma_deal_risk_score: int  # 0 (clean) to 100 (severe deal blockers)
    ma_readiness_rating: str  # READY, CONDITIONAL, AT_RISK, BLOCKED
    total_oss_components: int
    strong_copyleft_count: int
    weak_copyleft_count: int
    permissive_count: int
    unknown_license_count: int
    active_ma_blockers: int
    waived_findings_count: int
    expired_waivers_count: int
    commercial_audit_exposure_usd: float
    oracle_java_exposure_usd: float
    openjdk_migration_cost_usd: float
    openjdk_annual_net_savings_usd: float
    openjdk_roi_pct: float
    total_saas_annual_spend_usd: float
    saas_annual_waste_usd: float
    total_addressable_financial_impact_usd: float
    remediation_waves: List[RemediationWave] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AssessmentReport:
    """Complete deterministic LicenseReady assessment output."""

    assessment_id: str
    generated_at_utc: str
    scanner_version: str
    mode: str  # REAL_SCAN or DEMO
    target_path: str
    saas_manifest_path: Optional[str]
    employee_count: int
    scanned_files: List[str] = field(default_factory=list)
    license_findings: List[LicenseFinding] = field(default_factory=list)
    commercial_findings: List[CommercialExposureFinding] = field(default_factory=list)
    saas_findings: List[SaaSShelfwareFinding] = field(default_factory=list)
    exceptions_applied: List[Dict[str, Any]] = field(default_factory=list)
    summary: Optional[RiskAndRoiSummary] = None
    playbooks: List[Dict[str, Any]] = field(default_factory=list)
    evidence_pack_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
