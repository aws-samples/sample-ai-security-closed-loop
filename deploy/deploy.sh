#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# Deploy SecLoop into the current AWS account/region.
# usage: [STACK_NAME=secloop] [CONFIG_FILE=path/to/config.json] deploy/deploy.sh   (alert recipients: config notify.*)
set -euo pipefail
cd "$(dirname "$0")/.."
export AWS_PAGER=""
REGION=${SECLOOP_REGION:-us-east-1}   # the stack runs in us-east-1 (global IAM / sign-in events); ignore ambient AWS_REGION
export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
ACCT=$(aws sts get-caller-identity --query Account --output text)
ART=secloop-artifacts-$ACCT-$REGION
BUILD=build
STACK=${STACK_NAME:-secloop}

echo "== account $ACCT region $REGION"
mkdir -p $BUILD
if [ -n "${CONFIG_FILE:-}" ]; then cp "$CONFIG_FILE" $BUILD/config.json; echo "config: $CONFIG_FILE（来自控制台）"; else node config/build_config.js $BUILD/config.json; fi
# organization mode is switched on / off only from the console: keep the deployed setting so a redeploy never removes it
if aws cloudformation describe-stacks --stack-name "$STACK" >/dev/null 2>&1; then
  if ! python3 -I - "$STACK" $BUILD/config.json $BUILD/deployed-config.json <<'PY'
import json, subprocess, sys
stack, path, tmp = sys.argv[1:4]
aws = lambda *a: json.loads(subprocess.run(["aws", *a, "--output", "json"], capture_output=True, text=True, check=True).stdout or "{}")
out = {o["OutputKey"]: o["OutputValue"] for o in aws("cloudformation", "describe-stacks", "--stack-name", stack)["Stacks"][0].get("Outputs", [])}
if "AppConfigApp" in out:
    tok = aws("appconfigdata", "start-configuration-session", "--application-identifier", out["AppConfigApp"], "--environment-identifier", out["AppConfigEnv"],
              "--configuration-profile-identifier", out["AppConfigProfile"])["InitialConfigurationToken"]
    subprocess.run(["aws", "appconfigdata", "get-latest-configuration", "--configuration-token", tok, tmp], check=True, capture_output=True)
    org = (json.load(open(tmp)) or {}).get("organization")
    if org:
        c = json.load(open(path)); c["organization"] = org; json.dump(c, open(path, "w"), ensure_ascii=False, indent=1)
        print("organization mode kept from the deployed config:", "enabled" if org.get("enabled") else "disabled")
PY
  then
    # without the deployed setting a redeploy could switch organization mode off: stop unless explicitly told to go on
    echo "无法读取已部署的配置（AppConfig）。如果确认未开启组织管理，设置 SECLOOP_SKIP_ORG_KEEP=yes 后重新运行。"
    [ "${SECLOOP_SKIP_ORG_KEEP:-}" = yes ] || exit 1
  fi
fi

# prerequisites (read-only check); the stack creates only what is missing
python3 -I deploy/preflight.py $BUILD/config.json > $BUILD/preflight.json
python3 -I - $BUILD/preflight.json <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
for x in p["ok"]: print("  ✓", x)
for x in p["warnings"]: print("  ! ", x)
for x in p["enable"]: print("  + 将开启：", x)
for x in p["errors"]: print("  ✗", x)
PY
if python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["errors"] else 1)' $BUILD/preflight.json; then
  echo "前置条件检查失败，停止部署"; exit 1
fi
if python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["enable"] else 1)' $BUILD/preflight.json; then
  if [ "${ENABLE_PREREQS:-}" != "yes" ]; then
    if [ -t 0 ]; then read -r -p "以上服务将由本栈开启并可能产生费用，继续？[y/N] " A; [ "$A" = y ] || { echo "已取消"; exit 1; }
    else echo "需要开启上述服务：确认后设置 ENABLE_PREREQS=yes 重新运行"; exit 1; fi
  fi
fi
PREREQ_PARAMS=$(python3 -I -c 'import json,sys; print(" ".join(f"{k}={v}" for k,v in json.load(open(sys.argv[1]))["params"].items()))' $BUILD/preflight.json)

# artifact bucket (private, encrypted, TLS only)
if ! aws s3api head-bucket --bucket "$ART" 2>/dev/null; then
  if [ "$REGION" = us-east-1 ]; then aws s3api create-bucket --bucket "$ART" >/dev/null
  else aws s3api create-bucket --bucket "$ART" --create-bucket-configuration LocationConstraint=$REGION >/dev/null; fi
  aws s3api put-public-access-block --bucket "$ART" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-encryption --bucket "$ART" --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"},"BucketKeyEnabled":true}]}'
  aws s3api put-bucket-policy --bucket "$ART" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"DenyInsecureTransport\",\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":[\"arn:aws:s3:::$ART\",\"arn:aws:s3:::$ART/*\"],\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}}]}"
fi

# code package (bundles a current boto3: the Lambda runtime's copy lacks the devops-agent client)
rm -rf $BUILD/pkg && mkdir -p $BUILD/pkg
python3 -m pip install --quiet --no-compile --target $BUILD/pkg boto3 >/dev/null
cp -r src/secloop src/handlers.py deploy/build_template.py $BUILD/pkg/
find $BUILD/pkg -name "__pycache__" -prune -exec rm -rf {} +
(cd $BUILD/pkg && rm -f ../code.zip && zip -qr ../code.zip .)
KEY=code/$(sha256sum $BUILD/code.zip | cut -c1-16).zip
aws s3 cp --quiet $BUILD/code.zip "s3://$ART/$KEY"

# permissions boundary of every main-stack role: its own stack, deployed only here with the caller's (administrator) credentials.
# The console's CloudFormation service role cannot change it; a stack also remembers the service role of its last update,
# which is why the boundary is not part of the main stack.
python3 -I deploy/build_template.py --boundary $BUILD/boundary-template.json
aws cloudformation deploy --stack-name "$STACK-boundary" --template-file $BUILD/boundary-template.json \
  --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset

python3 -I deploy/build_template.py $BUILD/config.json "$ART" "$KEY" $BUILD/template.json
aws cloudformation deploy --stack-name "$STACK" --template-file $BUILD/template.json --s3-bucket "$ART" \
  --capabilities CAPABILITY_NAMED_IAM --parameter-overrides $PREREQ_PARAMS --no-fail-on-empty-changeset
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs' --output table
python3 -I deploy/cost_report.py || true   # this month's cost of the services SecLoop uses (Cost Explorer)
