#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# AK/SK leak response — run by a person, with their own AWS credentials. DevOps Agent stays read-only and proposes these commands.
#
# Investigate (read-only):
#   leak-response.sh report       <user> [--since YYYY-MM-DDTHH:MMZ | --lookback-minutes N]   # start the pipeline (containment approval + Agent investigation)
#   leak-response.sh list-created <user> [--since ... | --lookback-minutes N]                 # identities / credentials created by <user>
#   leak-response.sh activity     <user> [--since ... | --lookback-minutes N]                 # all CloudTrail activity of <user>, every enabled region
# Respond (changes, confirmation required, written to the audit log):
#   leak-response.sh contain      <user|role> [--dry-run]       # AWSSupport-ContainIAMPrincipal: disable keys, remove console, deny policy, backup to S3
#   leak-response.sh restore      <user|role> <backup-key>      # restore from the containment backup
#   leak-response.sh disable-key  <user> <access-key-id>        # reversible
#   leak-response.sh delete-key   <user> <access-key-id>        # irreversible
#   leak-response.sh delete-user  <user>                        # irreversible; configuration is backed up to S3 first
# Default look-back: config analysis.leak.lookbackMinutes (7 days = 10080). Times are UTC, minute precision.
set -euo pipefail
export AWS_PAGER=""
REGION=${SECLOOP_REGION:-us-east-1}   # the stack runs in us-east-1 (global IAM / sign-in events); ignore ambient AWS_REGION
export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
ACCT=$(aws sts get-caller-identity --query Account --output text)
CALLER=$(aws sts get-caller-identity --query Arn --output text)
BACKUP=secloop-contain-backup-$ACCT-$REGION
AUDIT=secloop-audit-$ACCT-$REGION
LOOKBACK_DEFAULT=10080
CMD=${1:-}; shift || true

window() {  # parse [--since T | --lookback-minutes N] -> START END (ISO, UTC)
  local since="" mins=$LOOKBACK_DEFAULT
  while [ $# -gt 0 ]; do case "$1" in --since) since=$2; shift 2;; --lookback-minutes) mins=$2; shift 2;; *) shift;; esac; done
  python3 -I -c 'import sys,datetime as d; n=d.datetime.now(d.timezone.utc).replace(second=0,microsecond=0); s=sys.argv[1]
st=d.datetime.strptime(s.rstrip("Z"),"%Y-%m-%dT%H:%M").replace(tzinfo=d.timezone.utc) if s else n-d.timedelta(minutes=int(sys.argv[2]))
print(st.strftime("%Y-%m-%dT%H:%M:00Z"), n.strftime("%Y-%m-%dT%H:%M:00Z"))' "$since" "$mins"
}
confirm() { read -r -p "$1 输入 $2 确认：" A; [ "$A" = "$2" ] || { echo "已取消"; exit 1; }; }
audit() {  # audit <action> <target> <result> [detail-json]
  local body; body=$(python3 -I -c 'import json,sys,datetime,hashlib; r={"record_type":"action_execution","executor":sys.argv[1],"action":sys.argv[2],"target":sys.argv[3],"result":sys.argv[4],"detail":json.loads(sys.argv[5]),"written_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),"source":"leak-response.sh"}; s=json.dumps(r,ensure_ascii=False,sort_keys=True); print(hashlib.sha256(s.encode()).hexdigest()); print(s)' "$CALLER" "$1" "$2" "$3" "${4:-{\}}")
  local h; h=$(echo "$body" | head -1); echo "$body" | tail -n +2 > /tmp/secloop-audit-$h.json
  aws s3api put-object --bucket "$AUDIT" --key "ai-security-loop/record_type=action_execution/year=$(date -u +%Y)/month=$(date -u +%m)/day=$(date -u +%d)/$h.json" \
    --body /tmp/secloop-audit-$h.json --content-type application/json >/dev/null && rm -f /tmp/secloop-audit-$h.json
}
principal_type() { aws iam get-user --user-name "$1" >/dev/null 2>&1 && echo "IAM user" || { aws iam get-role --role-name "$1" >/dev/null 2>&1 && echo "IAM role" || echo ""; }; }
caller_iam_arn() {  # BackupS3BucketAccess needs an IAM role/user ARN, not an STS session ARN
  case "$CALLER" in
    arn:aws:sts::*:assumed-role/*) aws iam get-role --role-name "$(echo "$CALLER" | cut -d/ -f2)" --query Role.Arn --output text;;
    *) echo "$CALLER";;
  esac
}
run_automation() {  # run_automation <document> <params-json-file>; prints final status and outputs
  local ex; ex=$(aws ssm start-automation-execution --document-name "$1" --parameters "file://$2" --query AutomationExecutionId --output text)
  echo "SSM Automation 执行 ID：$ex"
  while :; do
    st=$(aws ssm get-automation-execution --automation-execution-id "$ex" --query AutomationExecution.AutomationExecutionStatus --output text)
    case "$st" in Pending|InProgress|Waiting) sleep 10;; *) break;; esac
  done
  echo "状态：$st"; aws ssm get-automation-execution --automation-execution-id "$ex" --query AutomationExecution.Outputs --output json | head -c 3000; echo
  EXEC_ID=$ex; EXEC_STATUS=$st
}

case "$CMD" in
report)
  U=$1; shift; read -r S E <<<"$(window "$@")"
  SINCE=""; LB=""; while [ $# -gt 0 ]; do case "$1" in --since) SINCE=$2; shift 2;; --lookback-minutes) LB=$2; shift 2;; *) shift;; esac; done
  P=$(python3 -I -c 'import json,sys; d={"userName":sys.argv[1],"reporter":sys.argv[2]}; sys.argv[3] and d.update(since=sys.argv[3]); sys.argv[4] and d.update(lookbackMinutes=int(sys.argv[4])); print(json.dumps(d))' "$U" "$CALLER" "$SINCE" "$LB")
  aws lambda invoke --function-name secloop-report-leak --cli-binary-format raw-in-base64-out --payload "$P" /tmp/secloop-report.json >/dev/null && cat /tmp/secloop-report.json; echo
  echo "已报告：$U，调查时间范围 $S 至 $E（UTC）。接下来会收到身份隔离的待审批通知和 DevOps Agent 调查报告。";;
list-created)
  U=$1; shift; read -r S E <<<"$(window "$@")"
  echo "$U 在 $S 至 $E 创建的身份与凭证（IAM 事件在 us-east-1）："
  aws cloudtrail lookup-events --region us-east-1 --lookup-attributes AttributeKey=Username,AttributeValue="$U" --start-time "$S" --end-time "$E" --output json \
    | python3 -I -c 'import json,sys
want={"CreateUser","CreateAccessKey","CreateLoginProfile","CreateRole","CreatePolicy","CreatePolicyVersion","AttachUserPolicy","AttachRolePolicy","PutUserPolicy","PutRolePolicy","AddUserToGroup","UpdateAssumeRolePolicy","CreateVirtualMFADevice"}
for e in sorted(json.load(sys.stdin).get("Events",[]), key=lambda x: x["EventTime"]):
    if e["EventName"] not in want: continue
    c=json.loads(e["CloudTrailEvent"]); rp=c.get("requestParameters") or {}; re=c.get("responseElements") or {}
    tgt=rp.get("userName") or rp.get("roleName") or rp.get("policyName") or rp.get("groupName") or ""
    key=((re.get("accessKey") or {}).get("accessKeyId")) or ""
    print("\t".join(str(x) for x in (e["EventTime"], e["EventName"], tgt, key, c.get("sourceIPAddress"), c.get("errorCode", "OK"), e["EventId"])))';;
activity)
  U=$1; shift; read -r S E <<<"$(window "$@")"
  echo "$U 在 $S 至 $E 的 CloudTrail 活动（按区域汇总，事件历史只含管理事件、最近 90 天）："
  for R in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
    aws cloudtrail lookup-events --region "$R" --lookup-attributes AttributeKey=Username,AttributeValue="$U" --start-time "$S" --end-time "$E" --output json 2>/dev/null \
      | python3 -I -c 'import json,sys,collections
ev=json.load(sys.stdin).get("Events",[]); r=sys.argv[1]
if ev:
    c=collections.Counter(e["EventName"] for e in ev); ts=sorted(e["EventTime"] for e in ev)
    print(f"[{r}] {len(ev)} 个事件，{ts[0]} ~ {ts[-1]}："+"，".join(f"{k}×{v}" for k,v in c.most_common(15)))' "$R"
  done;;
contain)
  N=$1; DRY=false; [ "${2:-}" = "--dry-run" ] && DRY=true
  T=$(principal_type "$N"); [ -n "$T" ] || { echo "找不到 IAM 用户或角色：$N"; exit 1; }
  [ "$DRY" = true ] || confirm "将隔离 $T $N：禁用访问密钥、移除控制台登录、附加拒绝策略（可能中断依赖该身份的应用）。" "$N"
  python3 -I -c 'import json,sys; print(json.dumps({"PrincipalType":[sys.argv[1]],"PrincipalName":[sys.argv[2]],"Action":["Contain"],"DryRun":[sys.argv[3]],"BackupS3BucketName":[sys.argv[4]],"BackupS3BucketAccess":[sys.argv[5]],"TagIdentifier":["Key=secloop,Value=contained"]}))' \
    "$T" "$N" "$DRY" "$BACKUP" "$(caller_iam_arn)" > /tmp/secloop-contain.json
  run_automation AWSSupport-ContainIAMPrincipal /tmp/secloop-contain.json
  audit "contain$([ "$DRY" = true ] && echo -dry-run)" "$T $N" "$EXEC_STATUS" "{\"execution_id\":\"$EXEC_ID\"}";;
restore)
  N=$1; K=$2; T=$(principal_type "$N"); [ -n "$T" ] || { echo "找不到 IAM 用户或角色：$N"; exit 1; }
  confirm "将从备份 $K 恢复 $T $N 的原配置（不会重新启用访问密钥）。" "$N"
  python3 -I -c 'import json,sys; print(json.dumps({"PrincipalType":[sys.argv[1]],"PrincipalName":[sys.argv[2]],"Action":["Restore"],"DryRun":["false"],"BackupS3BucketName":[sys.argv[3]],"BackupS3KeyName":[sys.argv[4]]}))' \
    "$T" "$N" "$BACKUP" "$K" > /tmp/secloop-restore.json
  run_automation AWSSupport-ContainIAMPrincipal /tmp/secloop-restore.json
  audit restore "$T $N" "$EXEC_STATUS" "{\"execution_id\":\"$EXEC_ID\",\"backup_key\":\"$K\"}";;
disable-key)
  U=$1; K=$2; aws iam update-access-key --user-name "$U" --access-key-id "$K" --status Inactive && echo "已禁用 $U 的访问密钥 $K（可用 update-access-key --status Active 恢复）"
  audit disable-key "$U/$K" Success;;
delete-key)
  U=$1; K=$2; confirm "将永久删除 $U 的访问密钥 $K（不可恢复）。" "$K"
  aws iam delete-access-key --user-name "$U" --access-key-id "$K" && echo "已删除"; audit delete-key "$U/$K" Success;;
delete-user)
  U=$1; aws iam get-user --user-name "$U" >/dev/null
  confirm "将永久删除 IAM 用户 $U 及其访问密钥、登录密码、MFA、策略与组成员关系（不可恢复，删除前备份配置到 s3://$BACKUP/manual/）。" "$U"
  TS=$(date -u +%Y%m%dT%H%M%SZ)
  python3 -I - "$U" > /tmp/secloop-user-$U.json <<'PY'
import json, subprocess, sys
u = sys.argv[1]
def a(*x):
    p = subprocess.run(["aws", "iam", *x, "--output", "json"], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 and p.stdout else None
inline = (a("list-user-policies", "--user-name", u) or {}).get("PolicyNames", [])
print(json.dumps({"user": (a("get-user", "--user-name", u) or {}).get("User"), "groups": a("list-groups-for-user", "--user-name", u),
                  "attached": a("list-attached-user-policies", "--user-name", u),
                  "inline": {n: (a("get-user-policy", "--user-name", u, "--policy-name", n) or {}).get("PolicyDocument") for n in inline},
                  "keys": a("list-access-keys", "--user-name", u), "mfa": a("list-mfa-devices", "--user-name", u),
                  "login_profile": a("get-login-profile", "--user-name", u)}, default=str, ensure_ascii=False, indent=1))
PY
  aws s3 cp --quiet /tmp/secloop-user-$U.json "s3://$BACKUP/manual/$U/$TS.json" && echo "配置已备份：s3://$BACKUP/manual/$U/$TS.json"
  aws iam delete-login-profile --user-name "$U" 2>/dev/null || true
  for K in $(aws iam list-access-keys --user-name "$U" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do aws iam delete-access-key --user-name "$U" --access-key-id "$K"; done
  for P in $(aws iam list-attached-user-policies --user-name "$U" --query 'AttachedPolicies[].PolicyArn' --output text); do aws iam detach-user-policy --user-name "$U" --policy-arn "$P"; done
  for P in $(aws iam list-user-policies --user-name "$U" --query 'PolicyNames' --output text); do aws iam delete-user-policy --user-name "$U" --policy-name "$P"; done
  for G in $(aws iam list-groups-for-user --user-name "$U" --query 'Groups[].GroupName' --output text); do aws iam remove-user-from-group --user-name "$U" --group-name "$G"; done
  for M in $(aws iam list-mfa-devices --user-name "$U" --query 'MFADevices[].SerialNumber' --output text); do
    aws iam deactivate-mfa-device --user-name "$U" --serial-number "$M"; case "$M" in arn:aws:iam::*:mfa/*) aws iam delete-virtual-mfa-device --serial-number "$M" || true;; esac; done
  for C in $(aws iam list-signing-certificates --user-name "$U" --query 'Certificates[].CertificateId' --output text); do aws iam delete-signing-certificate --user-name "$U" --certificate-id "$C"; done
  for K in $(aws iam list-ssh-public-keys --user-name "$U" --query 'SSHPublicKeys[].SSHPublicKeyId' --output text); do aws iam delete-ssh-public-key --user-name "$U" --ssh-public-key-id "$K"; done
  for C in $(aws iam list-service-specific-credentials --user-name "$U" --query 'ServiceSpecificCredentials[].ServiceSpecificCredentialId' --output text); do aws iam delete-service-specific-credential --user-name "$U" --service-specific-credential-id "$C"; done
  aws iam delete-user --user-name "$U" && echo "已删除用户 $U"
  audit delete-user "$U" Success "{\"backup\":\"s3://$BACKUP/manual/$U/$TS.json\"}";;
*) sed -n '2,17p' "$0"; exit 2;;
esac
