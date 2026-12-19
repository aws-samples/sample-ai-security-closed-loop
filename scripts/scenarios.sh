#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# End-to-end scenarios. Every test resource is named secloop-test-* so cleanup can find it (remediation itself is not limited to these names).
# usage: scripts/scenarios.sh s1|s2|s3|s4|idc|iam|status|cleanup
set -euo pipefail
export AWS_PAGER=""
REGION=${SECLOOP_REGION:-us-east-1}   # the stack runs in us-east-1 (global IAM / sign-in events); ignore ambient AWS_REGION
export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
ACCT=$(aws sts get-caller-identity --query Account --output text)
USER=secloop-test-noaccess
TRAIL=secloop-test-trail
TBUCKET=secloop-test-trail-logs-$ACCT
SM=arn:aws:states:$REGION:$ACCT:stateMachine:secloop-pipeline

case "${1:-}" in
s1) # 审批路径：给一个没有任何凭证的测试用户附加 AdministratorAccess → admin_policy 规则
  aws iam get-user --user-name $USER >/dev/null 2>&1 || \
    aws iam create-user --user-name $USER --tags Key=purpose,Value=secloop-test Key=credentials,Value=none >/dev/null
  aws iam attach-user-policy --user-name $USER --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
  echo "已附加 AdministratorAccess 到 $USER（该用户没有密码和访问密钥）。等待 CloudTrail → EventBridge（通常 1–5 分钟）";;
s2) # 自动路径：停用测试 trail → trail_tamper 规则 → 自动 StartLogging
  if ! aws s3api head-bucket --bucket $TBUCKET 2>/dev/null; then
    aws s3api create-bucket --bucket $TBUCKET >/dev/null
    aws s3api put-public-access-block --bucket $TBUCKET --public-access-block-configuration \
      BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
    aws s3api put-bucket-policy --bucket $TBUCKET --policy "{\"Version\":\"2012-10-17\",\"Statement\":[
      {\"Sid\":\"AclCheck\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:GetBucketAcl\",\"Resource\":\"arn:aws:s3:::$TBUCKET\",
       \"Condition\":{\"StringEquals\":{\"aws:SourceArn\":\"arn:aws:cloudtrail:$REGION:$ACCT:trail/$TRAIL\"}}},
      {\"Sid\":\"Write\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::$TBUCKET/AWSLogs/$ACCT/*\",
       \"Condition\":{\"StringEquals\":{\"s3:x-amz-acl\":\"bucket-owner-full-control\",\"aws:SourceArn\":\"arn:aws:cloudtrail:$REGION:$ACCT:trail/$TRAIL\"}}}]}"
  fi
  aws cloudtrail get-trail --name $TRAIL >/dev/null 2>&1 || aws cloudtrail create-trail --name $TRAIL --s3-bucket-name $TBUCKET >/dev/null
  aws cloudtrail start-logging --name $TRAIL; sleep 5
  aws cloudtrail stop-logging --name $TRAIL
  echo "已停止 $TRAIL 的日志记录（测试 trail，单区域）。等待检测与自动恢复";;
s4) # 身份隔离：模拟一条“停用 MFA”CloudTrail 事件（目标为无凭证的测试用户），走完整链路 → 审批 → AWSSupport-ContainIAMPrincipal
  CU=secloop-test-contain
  aws iam get-user --user-name $CU >/dev/null 2>&1 || aws iam create-user --user-name $CU --tags Key=purpose,Value=secloop-test Key=credentials,Value=none >/dev/null
  python3 -I -c 'import json,sys,uuid,datetime; t=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"); print(json.dumps({"rule":"mfa_removed","event":{"source":"aws.iam","detail-type":"AWS API Call via CloudTrail","detail":{"eventSource":"iam.amazonaws.com","eventName":"DeactivateMFADevice","eventID":"simulated-"+uuid.uuid4().hex,"eventTime":t,"awsRegion":"us-east-1","recipientAccountId":sys.argv[1],"sourceIPAddress":"simulated","userIdentity":{"type":"AssumedRole","arn":"simulated"},"requestParameters":{"userName":sys.argv[2],"serialNumber":"simulated"}}}}))' "$ACCT" "$CU" > /tmp/secloop-s4.json
  aws lambda invoke --function-name secloop-ct-collector --cli-binary-format raw-in-base64-out --payload file:///tmp/secloop-s4.json /tmp/secloop-s4-out.json >/dev/null && cat /tmp/secloop-s4-out.json; echo
  echo "已注入模拟事件（停用 MFA → $CU）。等待待审批通知";;
s3) # 原生来源：把一条已有的 Access Analyzer 发现送入流水线（模拟 Security Hub 导入事件）
  F=$(aws securityhub get-findings --filters '{"ProductName":[{"Value":"IAM Access Analyzer","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' \
      --max-items 1 --query 'Findings[0]' --output json)
  [ "$F" = "null" ] && { echo "没有 Access Analyzer 发现"; exit 0; }
  python3 -I -c 'import json,sys; print(json.dumps({"detail":{"findings":[json.load(sys.stdin)]}}))' <<<"$F" > /tmp/secloop-s3-input.json
  aws stepfunctions start-execution --state-machine-arn $SM --name "s3-aa-$(date +%s)" --input file:///tmp/secloop-s3-input.json --query executionArn --output text;;
iam)
  aws lambda invoke --function-name secloop-iam-scanner --payload '{}' --cli-binary-format raw-in-base64-out /tmp/secloop-iam.json >/dev/null && cat /tmp/secloop-iam.json; echo;;
idc)
  aws lambda invoke --function-name secloop-idc-scanner --payload '{}' --cli-binary-format raw-in-base64-out /tmp/secloop-idc.json >/dev/null && cat /tmp/secloop-idc.json; echo;;
status)
  echo "== executions"; aws stepfunctions list-executions --state-machine-arn $SM --max-items 10 --query 'executions[].[name,status,startDate]' --output text
  echo "== incidents"; aws dynamodb scan --table-name secloop-incidents --query 'Items[].[incident_key.S,priority.S,status.S,approval_status.S,title.S]' --output text | cut -c1-200
  echo "== audit records"; aws s3 ls "s3://secloop-audit-$ACCT-$REGION/ai-security-loop/" --recursive | awk '{print $4}' | sed -E 's#ai-security-loop/record_type=([^/]+)/.*#\1#' | sort | uniq -c;;
cleanup) # 删除场景创建的测试资源（仅 secloop-test-*）
  for p in $(aws iam list-attached-user-policies --user-name $USER --query 'AttachedPolicies[].PolicyArn' --output text 2>/dev/null); do aws iam detach-user-policy --user-name $USER --policy-arn $p; done
  aws iam delete-user --user-name $USER 2>/dev/null && echo "deleted user $USER" || true
  CU=secloop-test-contain
  for p in $(aws iam list-user-policies --user-name $CU --query 'PolicyNames' --output text 2>/dev/null); do aws iam delete-user-policy --user-name $CU --policy-name $p; done
  for t in $(aws iam list-user-tags --user-name $CU --query 'Tags[].Key' --output text 2>/dev/null); do aws iam untag-user --user-name $CU --tag-keys $t; done
  aws iam delete-user --user-name $CU 2>/dev/null && echo "deleted user $CU" || true
  aws cloudtrail delete-trail --name $TRAIL 2>/dev/null && echo "deleted trail $TRAIL" || true
  if aws s3api head-bucket --bucket $TBUCKET 2>/dev/null; then aws s3 rm "s3://$TBUCKET" --recursive --quiet; aws s3api delete-bucket --bucket $TBUCKET && echo "deleted bucket $TBUCKET"; fi;;
*) echo "usage: $0 s1|s2|s3|s4|idc|iam|status|cleanup"; exit 2;;
esac
