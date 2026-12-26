#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# One-time organization setup for running SecLoop in a dedicated security account (recommended).
# Run in the ORGANIZATION MANAGEMENT ACCOUNT with administrator credentials:
#
#   deploy/org-bootstrap.sh <security-account-id>                 # read-only: show what is missing
#   CONFIRM=yes deploy/org-bootstrap.sh <security-account-id>     # apply
#   CONFIRM=yes UNDO=yes deploy/org-bootstrap.sh <security-account-id>   # remove the delegations (trusted access is kept)
#
# What it does (each step is skipped when already in place):
#   1. trusted access for CloudFormation StackSets, Security Hub, IAM Access Analyzer, AWS CloudTrail, Amazon GuardDuty
#   2. registers the security account as delegated administrator for:
#        member.org.stacksets.cloudformation.amazonaws.com  (StackSets: deploy member resources)   required
#        securityhub.amazonaws.com                          (Security Hub: aggregate findings)     required
#        access-analyzer.amazonaws.com                      (organization analyzers)               optional
#        cloudtrail.amazonaws.com                           (organization trail)                   optional
#        guardduty.amazonaws.com                            (GuardDuty: threat findings)           recommended
#        sso.amazonaws.com                                  (IAM Identity Center scan: read        when an organization instance
#                                                            permission sets / assignments)         exists in this Region; IDC=no skips
# The management account itself gets no SecLoop resources; SecLoop and its console run in the security account.
set -euo pipefail
export AWS_PAGER=""
export AWS_REGION=${SECLOOP_REGION:-us-east-1} AWS_DEFAULT_REGION=${SECLOOP_REGION:-us-east-1}

SEC=${1:-}
[[ "$SEC" =~ ^[0-9]{12}$ ]] || { echo "usage: $0 <security-account-id>"; exit 2; }
ME=$(aws sts get-caller-identity --query Account --output text)
MGMT=$(aws organizations describe-organization --query Organization.MasterAccountId --output text)
[ "$ME" = "$MGMT" ] || { echo "请在组织管理账号 $MGMT 中运行（当前凭证属于 $ME）"; exit 1; }
[ "$SEC" != "$MGMT" ] || { echo "安全账号不能是管理账号"; exit 1; }
STATUS=$(aws organizations describe-account --account-id "$SEC" --query Account.Status --output text)
[ "$STATUS" = "ACTIVE" ] || { echo "账号 $SEC 不是组织中的有效账号（$STATUS）"; exit 1; }

STACKSETS=member.org.stacksets.cloudformation.amazonaws.com
SERVICES="securityhub.amazonaws.com access-analyzer.amazonaws.com cloudtrail.amazonaws.com guardduty.amazonaws.com"
enabled=$(aws organizations list-aws-service-access-for-organization --query 'EnabledServicePrincipals[].ServicePrincipal' --output text)
delegated=$(aws organizations list-delegated-services-for-account --account-id "$SEC" --query 'DelegatedServices[].ServicePrincipal' --output text 2>/dev/null || true)
cfn=$(aws cloudformation describe-organizations-access --query Status --output text)
sh_admin=$(aws securityhub list-organization-admin-accounts --query "AdminAccounts[?Status=='ENABLED'].AccountId" --output text 2>/dev/null || true)
# IAM Identity Center: organization instance in this Region, and its delegated administrator (at most one)
idc=$(aws sso-admin list-instances --query 'Instances[0].InstanceArn' --output text 2>/dev/null || true); [ "$idc" = "None" ] && idc=""
idc_admin=$(aws organizations list-delegated-administrators --service-principal sso.amazonaws.com --query 'DelegatedAdministrators[0].Id' --output text 2>/dev/null || true); [ "$idc_admin" = "None" ] && idc_admin=""
gd_admin=$(aws guardduty list-organization-admin-accounts --query "AdminAccounts[?AdminStatus=='ENABLED'].AdminAccountId" --output text 2>/dev/null || true)
has() { local l=" ${1//$'\t'/ } "; [[ "$l" == *" $2 "* ]]; }   # CLI text output separates values with tabs

todo=(); notes=()
if [ "${UNDO:-}" = "yes" ]; then
  has "$delegated" sso.amazonaws.com && todo+=("aws organizations deregister-delegated-administrator --account-id $SEC --service-principal sso.amazonaws.com")
  has "$delegated" "$STACKSETS" && todo+=("aws organizations deregister-delegated-administrator --account-id $SEC --service-principal $STACKSETS")
  has "$delegated" access-analyzer.amazonaws.com && todo+=("aws organizations deregister-delegated-administrator --account-id $SEC --service-principal access-analyzer.amazonaws.com")
  has "$delegated" cloudtrail.amazonaws.com && todo+=("aws cloudtrail deregister-organization-delegated-admin --delegated-admin-account-id $SEC")
  [ "$sh_admin" = "$SEC" ] && todo+=("aws securityhub disable-organization-admin-account --admin-account-id $SEC")
  [ "$gd_admin" = "$SEC" ] && todo+=("aws guardduty disable-organization-admin-account --admin-account-id $SEC")
else
  [ "$cfn" = "ENABLED" ] || todo+=("aws cloudformation activate-organizations-access")
  for sp in $SERVICES; do has "$enabled" "$sp" || todo+=("aws organizations enable-aws-service-access --service-principal $sp"); done
  has "$delegated" "$STACKSETS" || todo+=("aws organizations register-delegated-administrator --account-id $SEC --service-principal $STACKSETS")
  if [ -n "$sh_admin" ] && [ "$sh_admin" != "$SEC" ]; then
    echo "Security Hub 委派管理员已是 $sh_admin。请先在该账号确认后取消（aws securityhub disable-organization-admin-account --admin-account-id $sh_admin），再重新运行。"
    exit 1
  fi
  [ "$sh_admin" = "$SEC" ] || todo+=("aws securityhub enable-organization-admin-account --admin-account-id $SEC")
  if [ -n "$gd_admin" ] && [ "$gd_admin" != "$SEC" ]; then
    echo "GuardDuty 委派管理员已是 $gd_admin。请先确认后取消（aws guardduty disable-organization-admin-account --admin-account-id $gd_admin），再重新运行。"
    exit 1
  fi
  [ "$gd_admin" = "$SEC" ] || todo+=("aws guardduty enable-organization-admin-account --admin-account-id $SEC")
  has "$delegated" access-analyzer.amazonaws.com || todo+=("aws organizations register-delegated-administrator --account-id $SEC --service-principal access-analyzer.amazonaws.com")
  has "$delegated" cloudtrail.amazonaws.com || todo+=("aws cloudtrail register-organization-delegated-admin --member-account-id $SEC")
  # IAM Identity Center (optional): lets the Identity Center scanner in the security account read permission sets and assignments
  if [ "${IDC:-yes}" = "no" ]; then
    notes+=("IAM Identity Center：已按 IDC=no 跳过")
  elif [ -z "$idc" ]; then
    notes+=("IAM Identity Center：$AWS_REGION 没有实例，跳过（实例在其他区域时，用 SECLOOP_REGION=<该区域> 再运行一次）")
  elif ! has "$enabled" sso.amazonaws.com; then   # an organization instance always has trusted access; an account instance has none
    notes+=("IAM Identity Center：$idc 是账号实例（不支持权限集，也不能委派），跳过；Identity Center 扫描需要组织实例")
  elif [ -n "$idc_admin" ] && [ "$idc_admin" != "$SEC" ]; then
    notes+=("IAM Identity Center：委派管理员已是 $idc_admin（只能有一个），未改动；安全账号的 Identity Center 扫描将跳过")
  elif ! has "$delegated" sso.amazonaws.com; then
    todo+=("aws organizations register-delegated-administrator --account-id $SEC --service-principal sso.amazonaws.com")
  fi
fi

echo "组织管理账号：$MGMT    安全账号：$SEC"
echo "已委派给安全账号：${delegated:-（无）}"
[ ${#notes[@]} -eq 0 ] || printf '说明：%s\n' "${notes[@]}"
if [ ${#todo[@]} -eq 0 ]; then echo "无需变更。"; exit 0; fi
echo "将执行："
printf '  %s\n' "${todo[@]}"
[ "${CONFIRM:-}" = "yes" ] || { echo; echo "只读预览。确认后运行：CONFIRM=yes $0 $SEC${UNDO:+ (UNDO=yes)}"; exit 0; }
for c in "${todo[@]}"; do echo "+ $c"; eval "$c" >/dev/null; done
echo "完成。到安全账号的 SecLoop 控制台“组织管理”页开启组织管理。"
