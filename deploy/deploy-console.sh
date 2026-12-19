#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# Deploy the hosted console (stack secloop-console) for an existing main stack.
# Order: create the stack (bucket empty) -> verify anonymous requests are denied -> upload the site.
# usage: [STACK_NAME=secloop] [CONSOLE_STACK=secloop-console] deploy/deploy-console.sh   (needs Node.js 18+ to build web/)
set -euo pipefail
cd "$(dirname "$0")/.."
export AWS_PAGER=""
REGION=${SECLOOP_REGION:-us-east-1}
export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
STACK=${STACK_NAME:-secloop}
CSTACK=${CONSOLE_STACK:-secloop-console}
BUILD=build
mkdir -p $BUILD

out() { aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text; }
CODE_BUCKET=$(out "$STACK" CodeS3Bucket); CODE_KEY=$(out "$STACK" CodeS3Key)
AUDIT_BUCKET=$(out "$STACK" AuditBucket); INCIDENTS=$(out "$STACK" IncidentsTable)
AUDIT_URI=$(out "$STACK" AuditLogS3Uri); AUDIT_PREFIX=${AUDIT_URI#s3://$AUDIT_BUCKET/}
[ -n "$CODE_BUCKET" ] && [ "$CODE_BUCKET" != None ] || { echo "主栈 $STACK 缺少 CodeS3Bucket 输出：先用最新的 deploy/deploy.sh 更新主栈"; exit 1; }
echo "== main stack $STACK · console stack $CSTACK · region $REGION"

python3 -I deploy/build_console_template.py "$STACK" $BUILD/console-template.json
aws cloudformation deploy --stack-name "$CSTACK" --template-file $BUILD/console-template.json --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides CodeBucket="$CODE_BUCKET" CodeKey="$CODE_KEY" AuditBucket="$AUDIT_BUCKET" AuditPrefix="$AUDIT_PREFIX" IncidentsTable="$INCIDENTS" \
  --no-fail-on-empty-changeset

URL=$(out "$CSTACK" ConsoleUrl); URL=${URL%/}
API=$(out "$CSTACK" ApiEndpoint); SITE=$(out "$CSTACK" SiteBucket)

# ---- gate check BEFORE uploading: anonymous API calls must be rejected by the JWT authorizer
for u in "$API/api/status" "$API/api/config" "$URL/api/status"; do
  for i in $(seq 1 30); do   # a new distribution can take minutes to answer
    code=$(curl -s -o $BUILD/anon.txt -w '%{http_code}' "$u" || true)
    [ "$code" != 000 ] && [ "$code" != 502 ] && [ "$code" != 503 ] && break; sleep 20
  done
  if [ "$code" != 401 ] || ! grep -qi unauthorized $BUILD/anon.txt; then
    echo "安全检查失败：匿名访问 $u 返回 $code（应为 JWT 授权器的 401 Unauthorized），停止，不上传页面"; cat $BUILD/anon.txt; exit 1
  fi
  echo "  ✓ 匿名访问被拒绝：$u → 401"
done
code=$(curl -s -o /dev/null -w '%{http_code}' "https://$SITE.s3.$REGION.amazonaws.com/index.html")
[ "$code" = 403 ] || { echo "安全检查失败：站点桶可直接访问（$code）"; exit 1; }
echo "  ✓ 站点桶不可直接访问（403）"

# ---- site files (static app shell; all data comes from the gated API)
cat > $BUILD/config.js <<EOF
window.SECLOOP_AUTH = {region: "$REGION", clientId: "$(out "$CSTACK" WebClientId)", domain: "$(out "$CSTACK" CognitoDomain)"};
EOF
(cd web && npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null)   # Cloudscape app -> web/dist
aws s3 sync --quiet --delete --exclude config.js web/dist "s3://$SITE/" --cache-control no-store
aws s3 cp --quiet $BUILD/config.js "s3://$SITE/config.js" --content-type "application/javascript; charset=utf-8" --cache-control no-store   # hosted-only, never in web/dist
aws cloudfront create-invalidation --distribution-id "$(out "$CSTACK" DistributionId)" --paths '/*' >/dev/null
echo "== 控制台：$URL/    看板：$URL/#/dashboard"
cat <<EOF
首次使用需创建管理员（无自助注册；首次登录设置新密码并绑定 TOTP）：
  aws cognito-idp admin-create-user --user-pool-id $(out "$CSTACK" UserPoolId) --username <邮箱> --user-attributes Name=email,Value=<邮箱> Name=email_verified,Value=true
  aws cognito-idp admin-add-user-to-group --user-pool-id $(out "$CSTACK" UserPoolId) --username <邮箱> --group-name SecLoopAdmin   # 只读用户用 SecLoopViewer
EOF
