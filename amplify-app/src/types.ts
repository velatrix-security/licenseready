export interface LicenseFinding {
  finding_id: string;
  package_name: string;
  version: string;
  ecosystem: string;
  spdx_license: string;
  license_category: string;
  severity: string;
  ma_blocker: boolean;
  source_file: string;
  obligation: string;
  recommended_action: string;
  suggested_replacement?: string | null;
  waived: boolean;
  waiver_id?: string | null;
}

export interface CommercialExposureFinding {
  finding_id: string;
  rule_id: string;
  vendor: string;
  product: string;
  severity: string;
  pricing_model: string;
  source_file: string;
  matched_indicator: string;
  estimated_annual_liability_usd: number;
  audit_trigger_summary: string;
  remediation_playbook_id: string;
  recommended_action: string;
  waived: boolean;
}

export interface SaaSShelfwareFinding {
  finding_id: string;
  vendor: string;
  application_name: string;
  category: string;
  purchased_seats: number;
  active_seats: number;
  inactive_seats_gt_60d: number;
  unit_annual_cost_usd: number;
  total_annual_spend_usd: number;
  estimated_annual_waste_usd: number;
  utilization_pct: number;
  days_to_renewal: number;
  auto_renewal_notice_days: number;
  severity: string;
  issue_types: string[];
  recommended_action: string;
}

export interface RemediationWave {
  wave_number: number;
  name: string;
  timeframe: string;
  focus: string;
  owner: string;
  finding_count: number;
  estimated_financial_impact_usd: number;
  actions: string[];
}

export interface Playbook {
  playbook_id: string;
  title: string;
  owner: string;
  estimated_effort_days: number;
  steps: string[];
}

export interface RiskAndRoiSummary {
  ma_deal_risk_score: number;
  ma_readiness_rating: string;
  total_oss_components: number;
  strong_copyleft_count: number;
  weak_copyleft_count: number;
  permissive_count: number;
  unknown_license_count: number;
  active_ma_blockers: number;
  waived_findings_count: number;
  expired_waivers_count: number;
  commercial_audit_exposure_usd: number;
  oracle_java_exposure_usd: number;
  openjdk_migration_cost_usd: number;
  openjdk_annual_net_savings_usd: number;
  openjdk_roi_pct: number;
  total_saas_annual_spend_usd: number;
  saas_annual_waste_usd: number;
  total_addressable_financial_impact_usd: number;
  remediation_waves: RemediationWave[];
}

export interface AssessmentReport {
  assessment_id: string;
  generated_at_utc: string;
  scanner_version: string;
  mode: string;
  target_path: string;
  saas_manifest_path?: string | null;
  employee_count: number;
  scanned_files: string[];
  license_findings: LicenseFinding[];
  commercial_findings: CommercialExposureFinding[];
  saas_findings: SaaSShelfwareFinding[];
  summary: RiskAndRoiSummary;
  playbooks: Playbook[];
}
