# LicenseReady Deployment Guide

## 1. Prerequisites

- AWS CLI v2 configured for the target AWS account.
- Node.js 20+ and npm 10+ for building the React portal.
- Python 3.10+ for running local or CI/CD scans.

## 2. Pre-Flight Credential Verification

```bash
aws sts get-caller-identity --output table
```

## 3. CloudFormation Authenticated Portal Deployment

The template `infrastructure/cloudformation/platform-stack.yaml` provisions:
- Encrypted S3 bucket with Block Public Access enabled.
- Amazon CloudFront distribution with Origin Access Control (OAC).
- Amazon Cognito User Pool with `LicenseAdmins` and `LicenseViewers` groups and a public PKCE SPA client.
- HTTP API Gateway with Cognito JWT Authorizer.
- Configurable Amazon CloudWatch Logs group (`CloudWatchLogGroupName`, default `/licenseready/audit-platform`).
- DynamoDB table for assessment trend history.
- EventBridge schedule rule for recurring compliance scans.

Run the dual env-var / interactive deployment script:

```bash
export LICENSEREADY_STACK_NAME="licenseready-platform"
export LICENSEREADY_ADMIN_EMAIL="admin@example.com"
export LICENSEREADY_LOG_GROUP="/licenseready/audit-platform"
export AWS_REGION="us-east-1"

./scripts/deploy-authenticated-app.sh
```

## 4. Custom Domain Setup (`license.velatrix.io`)

LicenseReady supports binding `license.velatrix.io` to the CloudFront distribution using a single wildcard ACM certificate (`*.velatrix.io`) provisioned in `us-east-1` (required by CloudFront).

### 4.1 Option A: Cloudflare DNS (CNAME)

Leave `ROUTE53_HOSTED_ZONE_ID` empty and provide the `us-east-1` ACM certificate ARN:

```bash
export LICENSEREADY_STACK_NAME="licenseready-platform"
export LICENSEREADY_ADMIN_EMAIL="admin@example.com"
export CUSTOM_DOMAIN_NAME="license.velatrix.io"
export ACM_CERTIFICATE_ARN="arn:aws:acm:us-east-1:<account-id>:certificate/<cert-id>"
export ROUTE53_HOSTED_ZONE_ID=""

./scripts/deploy-authenticated-app.sh
```

After deployment, add the CNAME record printed by the script in Cloudflare DNS (set Proxy status to **DNS only** / gray cloud so CloudFront terminates TLS):

- **Type:** `CNAME`
- **Name:** `license` (or `license.velatrix.io`)
- **Target:** `<CloudFrontCnameTarget>` (from stack output)

### 4.2 Option B: Amazon Route 53 (Alias)

Pass your Route 53 Hosted Zone ID so CloudFormation automatically creates the `A` Alias record pointing to the CloudFront distribution (`HostedZoneId: Z2FDTNDATAQYW2`):

```bash
export LICENSEREADY_STACK_NAME="licenseready-platform"
export LICENSEREADY_ADMIN_EMAIL="admin@example.com"
export CUSTOM_DOMAIN_NAME="license.velatrix.io"
export ACM_CERTIFICATE_ARN="arn:aws:acm:us-east-1:<account-id>:certificate/<cert-id>"
export ROUTE53_HOSTED_ZONE_ID="Z0123456789ABCDEFGHIJ"

./scripts/deploy-authenticated-app.sh
```

## 5. Post-Deployment Verification

1. Open the `CustomPortalUrl` (or `PortalCloudFrontUrl`) printed at the end of the deployment script.
2. Check the initial administrator email for the temporary Amazon Cognito password.
3. Complete the first-time password change and verify group assignment (`LicenseAdmins`).
4. Confirm API access logs appear in the configured CloudWatch Logs group.

## 6. Teardown

```bash
./scripts/teardown.sh
```
