#!/usr/bin/env bash
set -euo pipefail

# LicenseReady Scan Runner (Dual env-var / interactive mode for AWS CloudShell & Linux)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"

MODE="${LICENSEREADY_MODE:-}"
TARGET_PATH="${LICENSEREADY_PATH:-}"
SAAS_MANIFEST="${LICENSEREADY_SAAS_MANIFEST:-}"
EMPLOYEE_COUNT="${LICENSEREADY_EMPLOYEE_COUNT:-}"
OUTPUT_DIR="${LICENSEREADY_OUTPUT_DIR:-reports}"

if [ -z "${MODE}" ]; then
  read -r -p "Select mode [scan/demo/cleanup] (default: demo): " MODE
  MODE="${MODE:-demo}"
fi

if [ "${MODE}" = "cleanup" ]; then
  echo "Cleaning generated reports and backups in ${REPO_ROOT}..."
  rm -rf "${REPO_ROOT}/reports" "${REPO_ROOT}/backups"
  echo "Cleanup complete."
  exit 0
fi

if [ -z "${EMPLOYEE_COUNT}" ]; then
  read -r -p "Enterprise employee count for Oracle Java pricing (default: 1200): " EMPLOYEE_COUNT
  EMPLOYEE_COUNT="${EMPLOYEE_COUNT:-1200}"
fi

if [ "${MODE}" = "demo" ]; then
  python3 -m licenseready demo --employee-count "${EMPLOYEE_COUNT}" --output-dir "${OUTPUT_DIR}"
  exit 0
fi

if [ -z "${TARGET_PATH}" ]; then
  read -r -p "Target repository path to scan (default: .): " TARGET_PATH
  TARGET_PATH="${TARGET_PATH:-.}"
fi

ARGS=(scan --path "${TARGET_PATH}" --employee-count "${EMPLOYEE_COUNT}" --output-dir "${OUTPUT_DIR}")
if [ -n "${SAAS_MANIFEST}" ]; then
  ARGS+=(--saas-manifest "${SAAS_MANIFEST}")
fi

python3 -m licenseready "${ARGS[@]}"
