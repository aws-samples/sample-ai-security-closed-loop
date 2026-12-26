# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Read-only prerequisite check before deployment (v0.1: identity + CloudTrail activity detection).

Prints a JSON object: {"params": {<CloudFormation parameter>: "true"|"false"}, "enable": [...], "ok": [...], "warnings": [...], "errors": [...]}.
A parameter is "true" only when the prerequisite is missing, so the stack creates exactly what is missing and never
touches existing resources.

usage: python3 -I preflight.py <config.json>
"""
import json
import os
import subprocess
import sys

CFG = json.load(open(sys.argv[1], encoding="utf-8"))
REGION = os.environ.get("AWS_REGION", "us-east-1")
out = {"params": {"EnableSecurityHub": "false", "CreateTrail": "false", "CreateExternalAnalyzer": "false", "CreateUnusedAnalyzer": "false",
                  "CreateConfigRecorder": "false", "EnableFsbp": "false", "EnableGuardDuty": "false"},
       "enable": [], "ok": [], "warnings": [], "errors": []}


def aws(*args):
    """Run an AWS CLI command; returns (ok, parsed JSON or error text)."""
    p = subprocess.run(["aws", *args, "--region", REGION, "--output", "json"], capture_output=True, text=True)
    if p.returncode != 0:
        return False, p.stderr.strip()
    return True, json.loads(p.stdout or "{}")


src = CFG["ingestion"]["sources"]

# 1. region: IAM / sign-in (global service) events are delivered to EventBridge in us-east-1 only
if REGION != "us-east-1":
    out["errors"].append(f"部署区域必须是 us-east-1（IAM、登录等全局服务事件只投递到 us-east-1），当前 {REGION}")

# 2. Security Hub CSPM
ok, r = aws("securityhub", "describe-hub")
if ok:
    out["ok"].append("Security Hub CSPM 已启用")
elif "not subscribed" in r.lower() or "InvalidAccessException" in r:
    out["params"]["EnableSecurityHub"] = "true"
    out["enable"].append("Security Hub CSPM（不开启默认安全标准；按导入事件计费，每账号区域每月前 1 万条免费）")
else:
    out["errors"].append(f"无法检查 Security Hub：{r[:200]}")

# 3. multi-region trail that is logging management events
if src.get("ct_detect"):
    ok, r = aws("cloudtrail", "describe-trails", "--include-shadow-trails")
    good = None
    for t in (r.get("trailList", []) if ok else []):
        if not t.get("IsMultiRegionTrail"):
            continue
        ok2, st = aws("cloudtrail", "get-trail-status", "--name", t["TrailARN"])
        ok3, sel = aws("cloudtrail", "get-event-selectors", "--trail-name", t["TrailARN"])
        mgmt = ok3 and (any(s.get("IncludeManagementEvents") for s in sel.get("EventSelectors", []) or [])
                        or any(any(f.get("Field") == "eventCategory" and "Management" in f.get("Equals", []) for f in a.get("FieldSelectors", []))
                               for a in sel.get("AdvancedEventSelectors", []) or []))
        if ok2 and st.get("IsLogging") and mgmt:
            good = t["Name"]
            break
    if good:
        out["ok"].append(f"多区域 CloudTrail trail 正在记录管理事件：{good}")
    elif ok:
        out["params"]["CreateTrail"] = "true"
        out["enable"].append("多区域 CloudTrail trail secloop-trail + 私有日志桶（管理事件第一份副本免费，S3 存储另计）")
    else:
        out["errors"].append(f"无法检查 CloudTrail：{r[:200]}")

# 4. Access Analyzer: external + unused access (account or organization zone of trust)
ok, r = aws("accessanalyzer", "list-analyzers")
if ok:
    types = {a["type"] for a in r.get("analyzers", []) if a.get("status") == "ACTIVE"}
    if src.get("aa_ext"):
        if types & {"ACCOUNT", "ORGANIZATION"}:
            out["ok"].append("Access Analyzer 外部访问分析器已存在")
        else:
            out["params"]["CreateExternalAnalyzer"] = "true"
            out["enable"].append("Access Analyzer 外部访问分析器 secloop-external（免费）")
    if src.get("aa_unused"):
        if types & {"ACCOUNT_UNUSED_ACCESS", "ORGANIZATION_UNUSED_ACCESS"}:
            out["ok"].append("Access Analyzer 未使用访问分析器已存在")
        else:
            out["params"]["CreateUnusedAnalyzer"] = "true"
            out["enable"].append("Access Analyzer 未使用访问分析器 secloop-unused（按分析的角色和用户数计费）")
else:
    out["errors"].append(f"无法检查 Access Analyzer：{r[:200]}")

# 4b. IAM.x controls: Config recorder recording IAM resource types + IAM controls enabled in Security Hub
if src.get("cspm_iam"):
    ok, r = aws("configservice", "describe-configuration-recorders")
    recs = [x for x in (r.get("ConfigurationRecorders", []) if ok else []) if not x.get("servicePrincipal")]
    if ok and not recs:
        out["params"]["CreateConfigRecorder"] = "true"
        out["enable"].append("Config 记录器 secloop-config + 私有桶（只记录 IAM 用户 / 角色 / 组 / 策略；按配置项计费）")
    elif ok:
        ok2, st = aws("configservice", "describe-configuration-recorder-status")
        rec = recs[0]
        stat = next((x for x in st.get("ConfigurationRecordersStatus", []) if x["name"] == rec["name"]), {}) if ok2 else {}
        rg = rec.get("recordingGroup", {})
        covers = rg.get("allSupported") or {"AWS::IAM::User", "AWS::IAM::Role"} <= set(rg.get("resourceTypes", []))
        if stat.get("recording") and covers:
            out["ok"].append(f"Config 记录器正在记录 IAM 资源：{rec['name']}")
        else:
            out["warnings"].append(f"已有 Config 记录器 {rec['name']}，但{'未在记录' if not stat.get('recording') else '未覆盖 IAM 资源类型'}"
                                   f"（lastStatus={stat.get('lastStatus')}）。每区域只能有一个记录器，栈不会修改它；需由记录器的所有者修复或授权后处理。"
                                   "IAM.x 中依赖配置项的控制项（如 IAM.1/2/21）可能不更新，周期型控制项（凭证、密码策略、根用户）不受影响")
    else:
        out["errors"].append(f"无法检查 Config：{r[:200]}")
    ok, r = aws("securityhub", "list-security-control-definitions", "--max-results", "100")
    ok2, std = aws("securityhub", "get-enabled-standards")
    if out["params"]["EnableSecurityHub"] == "true" or (ok2 and not std.get("StandardsSubscriptions")):
        out["params"]["EnableFsbp"] = "true"   # IAM.x controls only run under a standard
        out["enable"].append("Security Hub 标准 AWS Foundational Security Best Practices（IAM.x 控制项需要；按安全检查次数计费）")
    elif ok2:
        out["ok"].append("Security Hub 已启用安全标准（IAM.x 控制项包含在 FSBP / CIS 中）")

# 4c. GuardDuty: threat findings (default features). An existing detector is used as it is and never changed.
if src.get("gd"):
    ok, r = aws("guardduty", "list-detectors")
    if ok and not r.get("DetectorIds"):
        out["params"]["EnableGuardDuty"] = "true"
        out["enable"].append("GuardDuty（默认功能：基础数据源 + 默认保护计划；按分析的事件与日志量计费，新区域首 30 天免费）")
    elif ok:
        ok2, det = aws("guardduty", "get-detector", "--detector-id", r["DetectorIds"][0])
        if ok2 and det.get("Status") == "ENABLED":
            out["ok"].append(f"GuardDuty 已启用（detector {r['DetectorIds'][0]}，发现推送频率 {det.get('FindingPublishingFrequency')}；SecLoop 不修改已有 detector）")
        else:
            out["warnings"].append(f"GuardDuty detector {r['DetectorIds'][0]} 未启用：不会产生 GuardDuty 发现（SecLoop 不修改已有 detector）")
    else:
        out["errors"].append(f"无法检查 GuardDuty：{str(r)[:200]}")

# 5. Identity Center organization instance (cannot be enabled by CloudFormation: management-account console only)
if src.get("idc_scan"):
    ok, r = aws("sso-admin", "list-instances")
    inst = (r.get("Instances") or []) if ok else []
    if not inst:
        out["warnings"].append("没有 IAM Identity Center 实例：Identity Center 扫描器将跳过（组织实例在管理账号启用；部署在安全账号时，由管理账号运行 deploy/org-bootstrap.sh 把本账号注册为 Identity Center 委派管理员）")
    else:
        ok2, r2 = aws("sso-admin", "list-permission-sets", "--instance-arn", inst[0]["InstanceArn"], "--max-results", "1")
        if ok2:
            out["ok"].append("IAM Identity Center 组织实例可用")
        else:
            out["warnings"].append("当前是 Identity Center 账号实例或无权读取权限集：Identity Center 扫描器将跳过"
                                   "（需组织实例，扫描器部署在管理账号或 Identity Center 委派管理员账号）")

# 5b. SES e-mail alerts
ses = CFG.get("notify", {}).get("ses", {}).get("from", "")
if not ses:
    out["warnings"].append("未配置 SES 发件地址：不发送告警邮件（config.notify.ses.from）")
else:
    def verified(addr):
        for ident in (addr, addr.split("@")[-1]):
            ok, r = aws("sesv2", "get-email-identity", "--email-identity", ident)
            if ok and r.get("VerifiedForSendingStatus"):
                return True
        return False
    if verified(ses):
        out["ok"].append(f"SES 发件地址已验证：{ses}")
    else:
        out["errors"].append(f"SES 发件地址未验证：{ses}（先执行 aws sesv2 create-email-identity 并完成验证，见《配置命令手册》§4）")
    ok, acct = aws("sesv2", "get-account")
    if ok and not acct.get("ProductionAccessEnabled"):
        n = CFG["notify"]
        to = sorted({x for r in n.get("rules", {}).values() for x in r.get("to", [])} | set(n.get("defaultTo", []))
                    | set(n.get("digest", {}).get("to", [])) | set(n.get("loopFailure", {}).get("to", [])))
        bad = [x for x in to if not verified(x)]
        out["warnings"].append("SES 处于沙箱：只能发给已验证的地址，每日上限 200 封" + (f"；以下收件人未验证，收不到告警：{', '.join(bad)}" if bad else "")
                               + "（申请生产访问：aws sesv2 put-account-details）")

# 6. DevOps Agent space for attack investigation
ag = CFG["analysis"]["agent"]
if True:   # attack investigation is always on
    if not ag.get("agentSpaceId"):
        out["warnings"].append("未配置 DevOps Agent space：攻击调查不会触发（config.analysis.agent.agentSpaceId）")
    else:
        ok, r = aws("devops-agent", "get-agent-space", "--agent-space-id", ag["agentSpaceId"])
        if ok:
            out["ok"].append(f"DevOps Agent space 可用：{r.get('agentSpace', {}).get('name', ag['agentSpaceId'])}")
        else:
            out["warnings"].append(f"DevOps Agent space {ag['agentSpaceId']} 不可用：攻击调查会失败并触发闭环异常告警")

print(json.dumps(out, ensure_ascii=False))
