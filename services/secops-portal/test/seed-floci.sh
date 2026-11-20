#!/usr/bin/env bash
# Seed one failing resource per major AWS posture service and a clean S3 control.
set -euo pipefail
: "${FLOCI_URL:?Set FLOCI_URL to the Floci endpoint}"
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-test}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-test}"
export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-us-east-1}"
export AWS_PAGER=""
awsf() { aws --endpoint-url "$FLOCI_URL" "$@"; }
seed_dir="$(mktemp -d)"
trap 'rm -rf "$seed_dir"' EXIT

awsf s3api create-bucket --bucket basyrix-public-cspm
awsf s3api create-bucket --bucket basyrix-clean-cspm
awsf s3api create-bucket --bucket basyrix-trail-cspm
# Only the deliberately vulnerable emulator fixture opts out. New Floci/AWS buckets default
# to blocking public policies; the clean control below remains fully blocked.
awsf s3api put-public-access-block --bucket basyrix-public-cspm --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
cat >"$seed_dir/public.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Sid":"PublicRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::basyrix-public-cspm/*"}]}
JSON
awsf s3api put-bucket-policy --bucket basyrix-public-cspm --policy "file://$seed_dir/public.json"
cat >"$seed_dir/tls.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Sid":"RequireTLS","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::basyrix-clean-cspm","arn:aws:s3:::basyrix-clean-cspm/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
JSON
awsf s3api put-bucket-policy --bucket basyrix-clean-cspm --policy "file://$seed_dir/tls.json"
awsf s3api put-public-access-block --bucket basyrix-clean-cspm --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
awsf s3api put-bucket-encryption --bucket basyrix-clean-cspm --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
awsf s3api put-bucket-versioning --bucket basyrix-clean-cspm --versioning-configuration Status=Enabled

awsf iam create-user --user-name basyrix-console-no-mfa >/dev/null
awsf iam create-login-profile --user-name basyrix-console-no-mfa --password 'TestPassword123!TestPassword123!' --password-reset-required >/dev/null

group_id="$(awsf ec2 create-security-group --group-name basyrix-open-ssh --description 'CSPM test security group' --query GroupId --output text)"
awsf ec2 authorize-security-group-ingress --group-id "$group_id" --protocol tcp --port 22 --cidr 0.0.0.0/0

awsf cloudtrail create-trail --name basyrix-stopped-trail --s3-bucket-name basyrix-trail-cspm --is-multi-region-trail >/dev/null
awsf cloudtrail stop-logging --name basyrix-stopped-trail

awsf kms create-key --description 'CSPM rotation test key' >/dev/null
