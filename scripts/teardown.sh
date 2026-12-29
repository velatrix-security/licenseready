#!/usr/bin/env bash
set -euo pipefail

# Teardown LicenseReady AWS stack and local generated outputs

STACK_NAME="${LICENSEREADY_STACK_NAME:-}"
AWS_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"

if [ -z "${STACK_NAME}" ]; then
  read -r -p "CloudFormation Stack Name to delete (default: licenseready-platform): " STACK_NAME
  STACK_NAME="${STACK_NAME:-licenseready-platform}"
fi

read -r -p "Confirm permanent deletion of stack '${STACK_NAME}' in '${AWS_REGION}' [y/N]: " CONFIRM
if [[ ! "${CONFIRM}" =~ ^[Yy]$ ]]; then
  echo "Teardown cancelled."
  exit 0
fi

BUCKET_NAME=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='PortalBucketName'].OutputValue" --output text 2>/dev/null || true)

if [ -n "${BUCKET_NAME}" ] && [ "${BUCKET_NAME}" != "None" ]; then
  echo "Emptying S3 bucket s3://${BUCKET_NAME}..."
  aws s3 rm "s3://${BUCKET_NAME}" --recursive --region "${AWS_REGION}" || true
fi

echo "Deleting CloudFormation stack ${STACK_NAME}..."
aws cloudformation delete-stack --region "${AWS_REGION}" --stack-name "${STACK_NAME}"
aws cloudformation wait stack-delete-complete --region "${AWS_REGION}" --stack-name "${STACK_NAME}"
echo "Stack ${STACK_NAME} deleted successfully."
