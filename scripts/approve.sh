#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# Approve or reject a pending remediation. Authenticated by your AWS credentials (IAM: dynamodb:Scan, states:SendTask*).
# usage: scripts/approve.sh <incident-key-prefix> approve|reject [comment]
set -euo pipefail
export AWS_PAGER=""
export AWS_REGION=${SECLOOP_REGION:-us-east-1} AWS_DEFAULT_REGION=${SECLOOP_REGION:-us-east-1}
PFX=$1; ACTION=$2; COMMENT=${3:-}
ITEM=$(aws dynamodb scan --table-name secloop-incidents \
  --filter-expression "begins_with(incident_key, :p) AND approval_status = :s" \
  --expression-attribute-values "{\":p\":{\"S\":\"$PFX\"},\":s\":{\"S\":\"pending\"}}" \
  --query 'Items[0]' --output json)
[ "$ITEM" = "null" ] && { echo "没有找到待审批的事件：$PFX"; exit 1; }
TOKEN=$(echo "$ITEM" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["approval_token"]["S"])')
TITLE=$(echo "$ITEM" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["title"]["S"])')
ME=$(aws sts get-caller-identity --query Arn --output text)
echo "事件：$TITLE"; echo "审批人：$ME"
if [ "$ACTION" = approve ]; then
  OUT=$(python3 -I -c 'import json,sys; print(json.dumps({"approved": True, "approver": sys.argv[1], "comment": sys.argv[2]}))' "$ME" "$COMMENT")
  aws stepfunctions send-task-success --task-token "$TOKEN" --task-output "$OUT"
  echo "已批准"
else
  aws stepfunctions send-task-failure --task-token "$TOKEN" --error Rejected --cause "rejected by $ME: $COMMENT"
  echo "已拒绝"
fi
