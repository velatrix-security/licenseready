#!/usr/bin/env bash
set -euo pipefail

# Deploy LicenseReady Authenticated Enterprise Portal (CloudFormation + S3/CloudFront + Cognito)

STACK_NAME="${LICENSEREADY_STACK_NAME:-}"
AWS_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
ADMIN_EMAIL="${LICENSEREADY_ADMIN_EMAIL:-}"
LOG_GROUP_NAME="${LICENSEREADY_LOG_GROUP:-/licenseready/audit-platform}"
CUSTOM_DOMAIN_NAME="${CUSTOM_DOMAIN_NAME:-license.velatrix.io}"
ACM_CERTIFICATE_ARN="${ACM_CERTIFICATE_ARN:-}"
ROUTE53_HOSTED_ZONE_ID="${ROUTE53_HOSTED_ZONE_ID:-}"

if [ -z "${STACK_NAME}" ]; then
  read -r -p "CloudFormation Stack Name (default: licenseready-platform): " STACK_NAME
  STACK_NAME="${STACK_NAME:-licenseready-platform}"
fi

if [ -z "${ADMIN_EMAIL}" ]; then
  read -r -p "Initial LicenseAdmins Cognito user email: " ADMIN_EMAIL
fi

if [ -z "${ADMIN_EMAIL}" ]; then
  echo "ERROR: Admin email is required." >&2
  exit 1
fi

echo "Verifying AWS caller identity..."
aws sts get-caller-identity --output table

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATE_FILE="${REPO_ROOT}/infrastructure/cloudformation/platform-stack.yaml"

echo "Deploying CloudFormation stack ${STACK_NAME} in ${AWS_REGION}..."
aws cloudformation deploy \
  --region "${AWS_REGION}" \
  --stack-name "${STACK_NAME}" \
  --template-file "${TEMPLATE_FILE}" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    AdminEmail="${ADMIN_EMAIL}" \
    CloudWatchLogGroupName="${LOG_GROUP_NAME}" \
    CustomDomainName="${CUSTOM_DOMAIN_NAME}" \
    AcmCertificateArn="${ACM_CERTIFICATE_ARN}" \
    Route53HostedZoneId="${ROUTE53_HOSTED_ZONE_ID}"

BUCKET_NAME=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='PortalBucketName'].OutputValue" --output text)
CF_URL=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='PortalCloudFrontUrl'].OutputValue" --output text)
CUSTOM_PORTAL_URL=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='CustomPortalUrl'].OutputValue" --output text)
CF_CNAME_TARGET=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontCnameTarget'].OutputValue" --output text)
COGNITO_DOMAIN=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='CognitoDomainUrl'].OutputValue" --output text)
CLIENT_ID=$(aws cloudformation describe-stacks --region "${AWS_REGION}" --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[?OutputKey=='CognitoAppClientId'].OutputValue" --output text)

ACTIVE_PORTAL_URL="${CUSTOM_PORTAL_URL:-${CF_URL}}"

echo "Building React portal with Cognito PKCE configuration..."
pushd "${REPO_ROOT}/amplify-app" >/dev/null
export VITE_COGNITO_DOMAIN="${COGNITO_DOMAIN}"
export VITE_COGNITO_CLIENT_ID="${CLIENT_ID}"
export VITE_COGNITO_REDIRECT_URI="${ACTIVE_PORTAL_URL}/"
npm ci --no-audit --no-fund
npm run build
aws s3 sync dist/ "s3://${BUCKET_NAME}/" --delete --region "${AWS_REGION}"
popd >/dev/null

echo "Deployment complete. Portal URL: ${ACTIVE_PORTAL_URL}"
if [ -z "${ROUTE53_HOSTED_ZONE_ID}" ]; then
  echo "Cloudflare DNS CNAME setup: CNAME ${CUSTOM_DOMAIN_NAME} -> ${CF_CNAME_TARGET} (DNS only / gray cloud)"
fi
