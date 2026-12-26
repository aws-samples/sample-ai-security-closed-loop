# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""② 研判 → ③ 分派 → ④ 处置 → ⑤ 验证留痕. Each handler is one Step Functions task."""
import json
import os
import re

from boto3.dynamodb.conditions import Attr, Key

from .common import ACCOUNT, REGION, acct_client, archive_guardduty, archive_own_finding, archive_snapshot, audit, client, close_incident, config, finding_account, gd_band, gd_context, in_scope, is_guardduty, principal_of, incident_key_of, incidents, log, now_iso, send_email, sha256, update_finding

LEVELS = ["HIGH", "MEDIUM", "LOW"]
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
# deployed runbooks: runbook -> verify kind
RUNBOOKS = {"SecLoop-DetachAdminPolicy": "detach_admin", "SecLoop-RestoreCloudTrail": "trail_logging",
            "SecLoop-DisableAccessKey": "disable_key", "AWSSupport-ContainIAMPrincipal": "contain", "SecLoop-IsolateEC2Instance": "isolate_ec2"}

# GuardDuty finding types that describe the same activity as a version-1 rule (CloudTrail rule / scanner / leak report).
# A finding of one side about the same principal as an open incident of the other side is merged into that incident
# (no second alert, no second remediation); it is resolved together with the incident.
GD_OVERLAP = [
    ("RootCredentialUsage", {"ct:root_usage", "ct:root_access_key"}),
    ("CloudTrailLoggingDisabled", {"ct:trail_tamper"}),
    ("LoggingConfigurationModified", {"ct:trail_tamper"}),
    ("DefenseEvasion:IAMUser", {"ct:trail_tamper", "ct:detector_disable"}),
    ("Stealth:IAMUser", {"ct:trail_tamper", "ct:detector_disable"}),
    ("Persistence:IAMUser", {"ct:user_create", "ct:access_key_create", "ct:admin_policy", "ct:bulk_user_create"}),
    ("PrivilegeEscalation:IAMUser", {"ct:admin_policy", "ct:trust_change", "iam:admin", "iam:other"}),
    ("ConsoleLoginSuccess", {"ct:console_no_mfa"}),
    ("InstanceCredentialExfiltration", {"leak:reported", "ct:bulk_user_create"}),
    ("CredentialAccess:IAMUser", {"leak:reported", "ct:bulk_user_create"}),
]
SECLOOP_ROLES = re.compile(r":role/secloop-(console-cfn|console-api|automation|org-automation|org-member|remediation|pipeline|collector|prereq-setup|org-trail-setup)$")


def _overlap(gd_type):
    return set().union(*[rules for key, rules in GD_OVERLAP if key in gd_type]) if gd_type else set()


def _rule_of(f):
    pf = f.get("ProductFields", {})
    if pf.get("secloop/rule"):
        return pf["secloop/rule"]
    cid = (f.get("Compliance") or {}).get("SecurityControlId", "")
    if cid.startswith("IAM."):
        return "cspm:" + cid
    if is_guardduty(f):
        return "guardduty"
    if f.get("GeneratorId", "").startswith("aws/access-analyzer") or "IAM Access Analyzer" in f.get("ProductName", ""):
        return "aa_unused" if "Unused" in json.dumps(f.get("Types", [])) else "aa_external"
    return "unknown"


def org_monitor_only(cfg):
    """Organization mode in 仅监测 (Monitor): alert and suggest, never run a runbook."""
    o = cfg.get("organization") or {}
    return bool(o.get("enabled")) and o.get("mode", "monitor") != "remediate"


def _suggestion(kind, rid, acct, policy_arn="", key_id=""):
    """What a person can run in the finding's account to fix it (AWS CLI)."""
    m = re.match(r"arn:aws:iam::\d+:(user|role|group)/(?:.*/)?([^/]+)$", rid or "")
    if kind == "detach_admin" and m:
        return f"aws iam detach-{m.group(1)}-policy --{m.group(1)}-name {m.group(2)} --policy-arn {policy_arn or 'arn:aws:iam::aws:policy/AdministratorAccess'}"
    if kind == "disable_key" and m and key_id:
        return f"aws iam update-access-key --user-name {m.group(2)} --access-key-id {key_id} --status Inactive"
    if kind == "trail_logging":
        return f"aws cloudtrail start-logging --name {rid}"
    if kind == "isolate_ec2" and re.match(r"^i-[0-9a-f]{8,17}$", key_id or ""):
        return ("aws ssm start-automation-execution --document-name SecLoop-IsolateEC2Instance "
                f"--parameters '{{\"InstanceId\":[\"{key_id}\"],\"AutomationAssumeRole\":[\"<执行角色 ARN>\"]}}'")
    if kind == "sg_public" and re.match(r"^sg-[0-9a-f]{8,17}$", rid or ""):
        return (f"aws ec2 describe-security-group-rules --filters Name=group-id,Values={rid} "
                "--query \"SecurityGroupRules[?!IsEgress && (CidrIpv4=='0.0.0.0/0' || CidrIpv6=='::/0')].[SecurityGroupRuleId,IpProtocol,FromPort,ToPort]\" "
                f"--output table   # 确认后撤销不需要的规则：aws ec2 revoke-security-group-ingress --group-id {rid} --security-group-rule-ids <规则 ID>")
    if kind == "contain" and m and m.group(1) in ("user", "role"):
        t = "IAM user" if m.group(1) == "user" else "IAM role"
        return ("aws ssm start-automation-execution --document-name AWSSupport-ContainIAMPrincipal --parameters "
                f"'{{\"PrincipalType\":[\"{t}\"],\"PrincipalName\":[\"{m.group(2)}\"],\"Action\":[\"Contain\"],\"DryRun\":[\"false\"],"
                f"\"BackupS3BucketName\":[\"<备份桶>\"],\"BackupS3BucketAccess\":[\"<执行角色 ARN>\"]}}'")
    return ""


def _label_rule(f, rule):
    """Map a finding to its label rule id (see console/model.js LABEL_RULES)."""
    pf = f.get("ProductFields", {})
    if rule == "leak_reported":
        return "leak:reported"
    if rule == "iam_high_priv":
        p = pf.get("secloop/policyArn", "")
        return "iam:admin" if p == ADMIN_POLICY or p.startswith("inline:") else "iam:other"
    if rule == "idc_high_priv":
        ps = pf.get("secloop/policies", "")
        return "idc:admin" if ADMIN_POLICY in ps or "inline:" in ps else "idc:other"
    if rule == "aa_external":
        return "aa:public" if "public access" in f.get("Title", "").lower() else "aa:cross_account"
    if rule == "aa_unused":
        return "aa:unused"
    if rule.startswith("cspm:"):
        return rule.replace(".", "_")   # cspm:IAM.1 -> cspm:IAM_1 (config paths split on ".")
    if rule == "guardduty":
        return "gd:" + gd_band(f)       # label table: one row per GuardDuty severity band
    if rule == "sg_open_world":         # all ports / admin / data store ports vs. web or other ports
        return "ct:sg_open_world" if pf.get("secloop/portClass") in ("all", "sensitive") else "ct:sg_open_web"
    if rule == "exposure_public":
        return "exposure:" + (pf.get("secloop/level") if pf.get("secloop/level") in ("sensitive", "open", "web") else "open")
    return "ct:" + rule


def _label(cfg, lrule):
    labels = cfg["risk"]["labels"]
    return labels.get(lrule) or (labels.get("cspm:default") if lrule.startswith("cspm:") else None) or "MEDIUM"


def _playbook(cfg, rule, gd_kind=""):
    tokens = {"aa_external": "Access Analyzer 外部访问", "aa_unused": "Access Analyzer 未使用访问", "idc_high_priv": "Identity Center 扫描",
              "iam_high_priv": "IAM 高权限扫描", "leak_reported": "泄漏报告", "exposure_public": "公网暴露扫描"}
    if rule == "guardduty":   # GuardDuty playbooks are chosen by the affected resource, the label by severity
        want = {"iam": "GuardDuty IAM", "ec2": "GuardDuty EC2"}.get(gd_kind, "GuardDuty 其他")
    else:
        want = rule.split(":", 1)[1] if rule.startswith("cspm:") else tokens.get(rule, "ct:" + rule)
    for pb in cfg["routing"]["playbooks"]:
        if pb.get("on") and want in [t.strip() for t in pb["match"].split("/")]:
            return pb
    return None


# ---------------------------------------------------------------- ② 研判（按规则打标签）
def triage(event, _ctx):
    """Input: one ASFF finding. Output: decision for the rest of the state machine. The label comes from a fixed rule table."""
    cfg, f = config(), event["finding"]
    ref = {"Id": f["Id"], "ProductArn": f["ProductArn"]}
    rule = _rule_of(f)
    res = (f.get("Resources") or [{}])[0]
    acct = finding_account(f)
    if not in_scope(acct, cfg):   # a Security Hub delegated admin receives the findings of every member account
        return {"skip": True, "reason": "account not in the organization scope", "account": acct}
    pf = f.get("ProductFields", {})
    lrule = _label_rule(f, rule)
    label = _label(cfg, lrule)
    policy_arn = pf.get("secloop/policyArn", "")
    incident_key = incident_key_of(f)
    gd = gd_context(f) if rule == "guardduty" else None
    resource = gd["resource"] if gd else res.get("Id", "")
    # correlation with the other source about the same IAM principal (GuardDuty <-> version-1 rules, see GD_OVERLAP)
    if gd:
        principal, corr, source = gd["principal"], _overlap(gd["type"]), "guardduty"
    else:
        principal = principal_of(pf.get("secloop/actor", "")) if pf.get("secloop/source") == "ct_detect" else resource
        corr, source = {lrule}, "secloop"
    principal_key = sha256("principal", acct, principal) if principal.startswith("arn:aws:iam::") and corr else ""

    # dedupe: one open incident per (generator, resource, account)
    tbl, upd = incidents(), f.get("UpdatedAt", now_iso())
    cur = tbl.get_item(Key={"incident_key": incident_key}).get("Item")
    if cur and cur.get("status") not in ("closed", "failed"):
        prev = cur.get("priority", "LOW")
        realert = prev in LEVELS and LEVELS.index(label) < LEVELS.index(prev)   # label went up: alert again
        tbl.update_item(Key={"incident_key": incident_key}, UpdateExpression="SET occurrences = occurrences + :one, last_seen = :t",
                        ExpressionAttributeValues={":one": 1, ":t": upd})
        if not realert:
            return {"skip": True, "reason": "duplicate of open incident", "incident_key": incident_key}

    # merge into an open incident of the other source about the same principal and the same activity (unless this one is more severe)
    if principal_key:
        hits = tbl.query(IndexName="principal", KeyConditionExpression=Key("principal_key").eq(principal_key)).get("Items", [])
        for h in hits:
            if (h.get("status") != "open" or h.get("source", "secloop") == source or h["incident_key"] == incident_key
                    or not (set(h.get("corr") or []) & corr) or (h.get("priority") in LEVELS and LEVELS.index(label) < LEVELS.index(h["priority"]))):
                continue
            rel = {"id": ref["Id"], "product_arn": ref["ProductArn"], "source": source, "rule": lrule}
            tbl.update_item(Key={"incident_key": h["incident_key"]},
                            UpdateExpression="SET occurrences = occurrences + :one, last_seen = :t, related = list_append(if_not_exists(related, :e), :r)",
                            ExpressionAttributeValues={":one": 1, ":t": upd, ":e": [], ":r": [rel]})
            update_finding(ref, note=f"[SecLoop] 与事件 {h['incident_key'][:12]}（{h.get('rule', '')}：{h.get('title', '')[:120]}）合并："
                                     "同一身份的同一类活动，已在该事件中处理", workflow="NOTIFIED",
                           fields={"secloop_incident": h["incident_key"], "secloop_rule": lrule, "secloop_merged": "true"})
            audit("correlation", {"incident_key": h["incident_key"], "merged_finding": rel, "principal": principal})
            return {"skip": True, "reason": "merged into a correlated incident", "incident_key": h["incident_key"]}

    # remediation: matched playbook
    pb = _playbook(cfg, rule, gd["kind"] if gd else "")
    remediation = {"action": "NONE", "executable": False, "note": "无匹配剧本"}
    if pb:
        need_approval = pb["approval"] != "auto"
        deployed = pb.get("runbook") in RUNBOOKS
        kind_rb = RUNBOOKS.get(pb.get("runbook"))
        key_id = gd["access_key_id"] if gd else pf.get("secloop/accessKeyId", "")
        info_ok = (kind_rb != "detach_admin" or policy_arn.startswith("arn:aws:iam::")) and \
                  (kind_rb != "disable_key" or bool(key_id)) and \
                  (kind_rb != "contain" or (re.match(r"arn:aws:iam::\d+:(user|role)/", resource) is not None
                                            and not re.search(r":role/(aws-service-role/|AWSServiceRoleFor)", resource))) and \
                  (kind_rb != "isolate_ec2" or bool(gd and gd["instance_id"]))
        auto = pb["action"].startswith("AUTO_")
        executable = auto and deployed and info_ok
        monitor = org_monitor_only(cfg)
        suggestion = _suggestion(kind_rb, resource, acct, policy_arn, (gd["instance_id"] if kind_rb == "isolate_ec2" else key_id)) if deployed else ""
        if rule in ("sg_open_world", "exposure_public"):   # notify only: a person decides which public rules are intended
            suggestion = _suggestion("sg_public", pf.get("secloop/groupId", ""), acct)
        if monitor and executable:
            executable = False
        note = "" if executable else ("仅监测模式：不执行处置，见建议" if monitor and auto and deployed and info_ok
                                      else "Runbook 未部署，降级为通知" if auto and not deployed
                                      else "缺少处置所需信息（内联策略 / 无访问密钥 ID / 非 IAM 用户或角色 / 服务关联角色或根用户 / 无实例 ID），降级为通知" if auto and not info_ok
                                      else "非自动处置动作")
        remediation = {"playbook": pb["id"], "action": pb["action"], "runbook": pb.get("runbook", ""), "rollback": pb.get("rollback", ""),
                       "verify": pb.get("verify", ""), "approval_required": need_approval, "executable": executable, "note": note,
                       "suggestion": suggestion}

    ag = cfg["analysis"]["agent"]
    investigate = bool(ag.get("agentSpaceId") and label == "HIGH"
                       and (pf.get("secloop/source") in ("ct_detect", "leak_report") or bool(gd)))
    self_caused = bool(gd and SECLOOP_ROLES.search(gd["principal"]))   # e.g. SecLoop itself stopped a trail while disabling organization mode
    when = (cfg["notify"].get("rules", {}).get(lrule) or {}).get("when") or ("digest" if label == "LOW" else "immediate")
    name_of = next((x for x in cfg["risk"]["labels"] if x == lrule), lrule)
    decision = {
        "skip": False, "finding_ref": ref, "incident_key": incident_key, "rule": rule, "label_rule": name_of,
        "title": f.get("Title", ""), "account": acct, "region": f.get("Region", REGION), "resource": resource,
        "resource_type": (gd or {}).get("resource_type") or res.get("Type", ""), "actor": pf.get("secloop/actor", "") or (gd or {}).get("principal", ""), "policy_arn": policy_arn,
        "access_key_id": (gd["access_key_id"] if gd else pf.get("secloop/accessKeyId", "")),
        "instance_id": (gd or {}).get("instance_id", ""), "gd_type": (gd or {}).get("type", ""), "self_caused": self_caused,
        "leak": {k.split("/")[1]: v for k, v in pf.items() if k in ("secloop/since", "secloop/lookbackMinutes", "secloop/firstEventTime", "secloop/createdUsers", "secloop/count")},
        "priority": label, "remediation": remediation, "investigate": investigate,
        "alert": {"when": when},
    }
    tbl.put_item(Item={"incident_key": incident_key, "status": "open", "priority": label, "occurrences": 1, "first_seen": upd,
                       "last_seen": upd, "finding_id": ref["Id"], "product_arn": ref["ProductArn"], "title": decision["title"],
                       "rule": lrule, "alert_when": when, "asff": json.dumps(archive_snapshot(f), ensure_ascii=False, default=str)[:300000],
                       "decision": json.dumps(decision, ensure_ascii=False), "source": source,
                       **({"principal_key": principal_key, "corr": sorted(corr)} if principal_key else {})})
    act = (f"{remediation['action']} {remediation.get('runbook', '')}" + ("（需审批）" if remediation.get("approval_required") else "")) \
        if remediation.get("executable") else f"通知（{remediation.get('note') or '无自动处置'}）"
    lvname = cfg["risk"]["levels"][label]["label"]
    note = (f"[SecLoop] 标签：{lvname}（规则 {lrule}）· 处置 {act}" + (" · DevOps Agent 调查" if investigate else "")
            + (" · 可能由 SecLoop 自身操作产生" if self_caused else ""))
    update_finding(ref, note=note, workflow="NOTIFIED", severity=label,
                   fields={"secloop_incident": incident_key, "secloop_label": label, "secloop_rule": lrule, "secloop_route": remediation["action"]})
    audit("analysis_verdict", {"incident_key": incident_key, "finding_ref": {"id": ref["Id"], "updated_at": upd}, "label": label, "label_rule": lrule, "rule": rule})
    audit("routing_decision", {"incident_key": incident_key, "remediation": remediation, "investigate": investigate, "alert_when": when})
    return decision


# ---------------------------------------------------------------- ③ 告警
def _render(d, kind="alert", extra=""):
    lv = config()["risk"]["levels"].get(d["priority"], {"label": d["priority"]})
    head = {"alert": "", "approval": "【待审批】", "result": "【处置结果】", "report": "【调查报告】", "loop": "【闭环异常】"}[kind]
    lines = [f"{head}【{lv['label']}】{d['title']}",
             f"账号：{d['account']} · {d['region']}", f"资源：{d['resource']}",
             f"标签：{lv['label']}（规则 {d.get('label_rule', '-')}）" + (" · DevOps Agent 调查中" if d.get("investigate") else ""),
             ("处置：" + (f"{d['remediation']['action']} {d['remediation'].get('runbook', '')}" + ("（需审批）" if d["remediation"].get("approval_required") else "")
                          if d["remediation"].get("executable") else f"通知（{d['remediation'].get('note') or '无自动处置'}）")),
             f"事件：{d['incident_key'][:16]}"]
    sug = d["remediation"].get("suggestion")
    if sug and not d["remediation"].get("executable"):
        lines.insert(-1, f"建议（在账号 {d['account']} 执行）：{sug}")
    if extra:
        lines.append(extra)
    return "\n".join(lines)


def _recipients(n, kind, d):
    """Per-finding recipients; empty = the default recipients."""
    to = n.get("loopFailure", {}).get("to") if kind == "loop" else (n.get("rules", {}).get(d.get("label_rule", "")) or {}).get("to")
    return to or n.get("defaultTo", [])


def _publish(d, kind, extra="", prio=None):
    """Email the message with SES, and publish it to the label's SNS topic (integration point for other systems)."""
    cfg = config()
    prio = prio or d["priority"]
    prio = {"P1": "HIGH", "P2": "HIGH", "P3": "MEDIUM", "P4": "LOW"}.get(prio, prio)   # incidents opened before the label change
    topic = os.environ[f"TOPIC_{prio}"] if kind != "loop" else os.environ["TOPIC_LOOP"]
    text = _render(d, kind, extra)
    lv = cfg["risk"]["levels"].get(prio, {}).get("label", prio)
    head = {"alert": "", "approval": "[待审批]", "result": "[处置结果]", "report": "[调查报告]", "loop": "[闭环异常]"}[kind]
    mail = send_email(_recipients(cfg["notify"], kind, d), f"[SecLoop][{lv}]{head} {d['title']}", text)
    msg = {"kind": kind, "priority": prio, "incident_key": d["incident_key"], "text": text}
    client("sns").publish(TopicArn=topic, Subject=f"[SecLoop][{prio}] {d['title']}"[:100], Message=json.dumps(msg, ensure_ascii=False),
                          MessageAttributes={"priority": {"DataType": "String", "StringValue": prio}, "kind": {"DataType": "String", "StringValue": kind}})
    audit("alert", {"incident_key": d["incident_key"], "priority": prio, "kind": kind, "channel": "ses", "email": mail, "topic": topic})


def notify(d, _ctx):
    if d["alert"]["when"] in ("digest", "none"):
        incidents().update_item(Key={"incident_key": d["incident_key"]}, UpdateExpression="SET digest_pending = :y",
                                ExpressionAttributeValues={":y": d["alert"]["when"] == "digest"})
        return {"sent": False, "reason": d["alert"]["when"]}
    _publish(d, "alert")
    return {"sent": True}


def digest(_event, _ctx):
    tbl = incidents()
    items = tbl.scan(FilterExpression=Attr("digest_pending").eq(True))["Items"]
    if not items:
        return {"sent": 0}
    names = {k: v["label"] for k, v in config()["risk"]["levels"].items()}
    lines = [f"【安全日报】待处理 {len(items)} 条"] + [f"{i + 1}. [{names.get(x['priority'], x['priority'])}] {x['title']}" for i, x in enumerate(items)]
    n = config()["notify"]
    msg = {"kind": "digest", "priority": "LOW", "text": "\n".join(lines)}
    mail = send_email(n["digest"].get("to") or n.get("defaultTo", []), f"[SecLoop] 安全日报：待处理 {len(items)} 条", msg["text"])
    client("sns").publish(TopicArn=os.environ["TOPIC_LOW"], Subject="[SecLoop] 安全日报", Message=json.dumps(msg, ensure_ascii=False),
                          MessageAttributes={"priority": {"DataType": "String", "StringValue": "LOW"}, "kind": {"DataType": "String", "StringValue": "digest"}})
    for x in items:
        tbl.update_item(Key={"incident_key": x["incident_key"]}, UpdateExpression="SET digest_pending = :n", ExpressionAttributeValues={":n": False})
    audit("alert", {"kind": "digest", "count": len(items), "channel": "ses", "email": mail, "incident_keys": [x["incident_key"] for x in items]})
    return {"sent": len(items)}


# ---------------------------------------------------------------- ② DevOps Agent 攻击调查
def _leak_window(d, cfg):
    """Investigation window for a suspected credential leak, minute precision (UTC)."""
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
    lk = d.get("leak") or {}
    if lk.get("since"):
        start = datetime.datetime.strptime(lk["since"].replace("Z", ""), "%Y-%m-%dT%H:%M").replace(tzinfo=datetime.timezone.utc)
    else:
        minutes = int(lk.get("lookbackMinutes") or cfg["analysis"].get("leak", {}).get("lookbackMinutes", 10080))
        start = now - datetime.timedelta(minutes=minutes)
    return start.strftime("%Y-%m-%dT%H:%MZ"), now.strftime("%Y-%m-%dT%H:%MZ")


def _leak_prompt(d, cfg):
    start, end = _leak_window(d, cfg)
    user = d["resource"].split("/")[-1]
    lk = d.get("leak") or {}
    return (f"疑似访问密钥泄漏，只读调查（不要做任何修改）。\n{_render(d)}\n"
            f"疑似泄漏的 IAM 用户：{user}（{d['resource']}）\n调查时间范围（UTC，精确到分钟）：{start} 至 {end}\n"
            + (f"触发信号：{lk.get('count')} 次 CreateUser，首次 {lk.get('firstEventTime')}，新建用户：{lk.get('createdUsers')}\n" if lk.get("count") else "")
            + "请基于 CloudTrail（事件历史，覆盖所有启用区域）完成并按以下标题输出：\n"
            "一、由该用户（及其新建的身份，递归追查）在时间范围内创建的身份与凭证：IAM 用户、角色、访问密钥（含 ID）、登录密码、策略与策略版本、组成员关系；每项给出创建时间、创建者、eventId。\n"
            "二、每个可疑身份在时间范围内的全部操作时间线：时间、区域、eventName、来源 IP、User-Agent、结果（成功 / 拒绝）、eventId。\n"
            "三、时间范围内被创建或修改的资源（EC2、Lambda、S3、安全组、IAM 策略等），修改前配置（如可得）与是否可安全回滚。\n"
            "四、编号处置清单：每项写明理由与风险，并给出人工执行的命令（使用 scripts/leak-response.sh：contain <用户|角色>、disable-key <用户> <密钥ID>、"
            "delete-key <用户> <密钥ID>、delete-user <用户>、restore <用户|角色> <备份Key>；其他资源给出 AWS CLI 命令）。先隔离、再删除；不要自行执行任何修改。")


def agent_start(d, _ctx):
    ag = config()["analysis"]["agent"]
    if d.get("rule") in ("bulk_user_create", "leak_reported"):
        desc = _leak_prompt(d, config())
    else:
        desc = (f"安全事件只读调查（不要做任何修改）。\n{_render(d)}\n调用者：{d.get('actor') or '未知'}\n"
                f"请调查：1) 该操作是否为授权变更（调用者身份、来源 IP、近期行为）；2) 同一调用者或资源在前后 24 小时内是否有其他可疑活动"
            f"（CloudTrail 管理事件）；3) 影响范围；4) 处置建议。输出：结论、证据（CloudTrail eventId）、建议。")
    r = client("devops-agent").create_backlog_task(agentSpaceId=ag["agentSpaceId"], taskType="INVESTIGATION",
                                                   title=f"[SecLoop {d['priority']}] {d['title']}"[:400], description=desc[:8000],
                                                   priority=ag.get("taskPriority", "CRITICAL"),
                                                   clientToken=d["incident_key"][:64])
    task = r.get("task", r)
    tid = task.get("taskId")
    audit("agent_task", {"incident_key": d["incident_key"], "agent_space_id": ag["agentSpaceId"], "task_id": tid, "action": "created"})
    return {"task_id": tid, "polls": 0}


def agent_poll(e, _ctx):
    ag, d, st = config()["analysis"]["agent"], e["decision"], e["agent"]
    da = client("devops-agent")
    task = da.get_backlog_task(agentSpaceId=ag["agentSpaceId"], taskId=st["task_id"]).get("task", {})
    status = task.get("status", "UNKNOWN")
    st = dict(st, polls=st.get("polls", 0) + 1, status=status)
    max_polls = max(1, int(ag.get("timeoutMinutes", 120)) // max(1, int(ag.get("pollMinutes", 5))))
    if status not in ("COMPLETED", "FAILED", "CANCELLED", "CANCELED") and st["polls"] < max_polls:
        st["done"] = False
        return st
    st["done"] = True
    report, ex_id = "", task.get("executionId")
    if ex_id:
        texts = []
        for page in da.get_paginator("list_journal_records").paginate(agentSpaceId=ag["agentSpaceId"], executionId=ex_id):
            for rec in page.get("records", []):
                try:
                    c = json.loads(rec.get("content", "{}"))
                except ValueError:
                    continue
                if c.get("role") == "assistant":
                    texts += [x["text"] for x in c.get("content", []) if isinstance(x, dict) and x.get("text")]
        # the final conclusion is the last substantial assistant message; earlier ones are progress notes
        report = next((t for t in reversed(texts) if len(t) >= 300), texts[-1] if texts else "")
    uri = audit("agent_report", {"incident_key": d["incident_key"], "task_id": st["task_id"], "execution_id": ex_id,
                                 "status": status, "report": report or "（未取到报告文本）"})
    update_finding(d["finding_ref"], note=f"[SecLoop] DevOps Agent 调查 {status}：{(report or '无报告文本')[:300]} … 全文 {uri}")
    if report:
        _publish(d, "report", f"调查结论（摘要）：{report[:600]}")
    return dict(st, report_uri=uri)


# ---------------------------------------------------------------- ④ 审批（Step Functions 回调令牌，IAM 认证）
def approval_request(e, _ctx):
    d, token = e["decision"], e["token"]
    incidents().update_item(Key={"incident_key": d["incident_key"]}, UpdateExpression="SET approval_token = :t, approval_status = :s",
                            ExpressionAttributeValues={":t": token, ":s": "pending"})
    extra = (f"审批：在已登录 AWS 凭证的终端执行 scripts/approve.sh {d['incident_key'][:16]} approve|reject"
             "（需 states:SendTaskSuccess 权限；未批准不执行）")
    _publish(d, "approval", extra)
    audit("approval", {"incident_key": d["incident_key"], "requested_action": d["remediation"]["runbook"], "decision": "requested"})
    return {"requested": True}


def approval_record(e, _ctx):
    d, a = e["decision"], e.get("approval", {})
    incidents().update_item(Key={"incident_key": d["incident_key"]}, UpdateExpression="SET approval_status = :s REMOVE approval_token",
                            ExpressionAttributeValues={":s": "approved" if a.get("approved") else "rejected"})
    audit("approval", {"incident_key": d["incident_key"], "requested_action": d["remediation"]["runbook"],
                       "decision": "approved" if a.get("approved") else "rejected", "approver": a.get("approver", ""), "comment": a.get("comment", "")})
    return {"approved": bool(a.get("approved"))}


# ---------------------------------------------------------------- ④ 处置（SSM Automation）
def _member(d):
    """Organization mode: (account, is_member). Member accounts run the SecLoopOrg-* runbooks with their own automation role."""
    acct = d.get("account") or ACCOUNT
    return acct, acct != ACCOUNT


def _automation_role(d):
    acct, member = _member(d)
    return f"arn:aws:iam::{acct}:role/secloop-org-automation" if member else os.environ["AUTOMATION_ROLE_ARN"]


def _runbook_params(d):
    rb, rid = d["remediation"]["runbook"], d["resource"]
    acct, member = _member(d)
    if rb == "SecLoop-DetachAdminPolicy":
        kind, name = re.match(r"arn:aws:iam::\d+:(user|role|group)/(?:.*/)?([^/]+)$", rid).groups()
        return {"PrincipalType": [kind], "PrincipalName": [name], "PolicyArn": [d.get("policy_arn") or "arn:aws:iam::aws:policy/AdministratorAccess"]}
    if rb == "SecLoop-RestoreCloudTrail":
        return {"TrailName": [rid.split("/")[-1]]}
    if rb == "SecLoop-DisableAccessKey":
        return {"UserName": [rid.split("/")[-1]], "AccessKeyId": [d["access_key_id"]]}
    if rb == "AWSSupport-ContainIAMPrincipal":
        kind, name = re.match(r"arn:aws:iam::\d+:(user|role)/(?:.*/)?([^/]+)$", rid).groups()
        return {"PrincipalType": ["IAM user" if kind == "user" else "IAM role"], "PrincipalName": [name], "Action": ["Contain"],
                "DryRun": ["false"],
                "BackupS3BucketName": [acct_client("ssm", acct).get_parameter(Name="/secloop-org/contain-backup-bucket")["Parameter"]["Value"]
                                       if member else os.environ["CONTAIN_BACKUP_BUCKET"]],
                "BackupS3BucketAccess": [_automation_role(d)], "TagIdentifier": ["Key=secloop,Value=contained"]}
    if rb == "SecLoop-IsolateEC2Instance":
        if not re.match(r"^i-[0-9a-f]{8,17}$", d.get("instance_id") or ""):
            raise ValueError("no EC2 instance ID in the finding")
        return {"InstanceId": [d["instance_id"]], "Snapshot": ["true"]}
    raise ValueError(f"runbook {rb} not deployed")


def remediate_start(d, _ctx):
    if org_monitor_only(config()):   # switched to 仅监测 while an approval was pending
        raise RuntimeError("仅监测模式：不执行处置（组织管理已切换为仅监测）")
    acct, member = _member(d)
    rb = d["remediation"]["runbook"]
    doc = rb.replace("SecLoop-", "SecLoopOrg-", 1) if member and rb.startswith("SecLoop-") else rb
    p = _runbook_params(d)
    p["AutomationAssumeRole"] = [_automation_role(d)]
    ex = acct_client("ssm", acct).start_automation_execution(DocumentName=doc, Parameters=p)["AutomationExecutionId"]
    audit("action_execution", {"incident_key": d["incident_key"], "action": d["remediation"]["action"], "runbook": doc, "account": acct,
                               "target": d["resource"], "execution_id": ex, "result": "started"})
    return {"execution_id": ex}


def remediate_status(e, _ctx):
    ex = acct_client("ssm", _member(e["decision"])[0]).get_automation_execution(AutomationExecutionId=e["remediation"]["execution_id"])["AutomationExecution"]
    st = ex["AutomationExecutionStatus"]
    done = st not in ("Pending", "InProgress", "Waiting", "Cancelling", "ChangeCalendarOverrideApproved", "Scheduled", "RunbookInProgress")
    out = dict(e["remediation"], status=st, done=done)
    if done:
        audit("action_execution", {"incident_key": e["decision"]["incident_key"], "runbook": e["decision"]["remediation"]["runbook"],
                                   "execution_id": out["execution_id"], "result": st, "failure": ex.get("FailureMessage", "")})
    return out


# ---------------------------------------------------------------- ⑤ 验证（复测）与关闭
def verify(e, _ctx):
    d = e["decision"]
    rb, rid = d["remediation"]["runbook"], d["resource"]
    passed, detail = False, ""
    acct = _member(d)[0]
    if RUNBOOKS.get(rb) == "detach_admin":
        kind, name = re.match(r"arn:aws:iam::\d+:(user|role|group)/(?:.*/)?([^/]+)$", rid).groups()
        iam = acct_client("iam", acct)
        fn = {"user": iam.list_attached_user_policies, "role": iam.list_attached_role_policies, "group": iam.list_attached_group_policies}[kind]
        arns = [x["PolicyArn"] for x in fn(**{f"{kind.capitalize()}Name": name})["AttachedPolicies"]]
        passed = (d.get("policy_arn") or "arn:aws:iam::aws:policy/AdministratorAccess") not in arns
        detail = f"当前附加策略：{arns}"
    elif RUNBOOKS.get(rb) == "trail_logging":
        s = acct_client("cloudtrail", acct).get_trail_status(Name=rid)
        passed, detail = bool(s.get("IsLogging")), f"IsLogging={s.get('IsLogging')}"
    elif RUNBOOKS.get(rb) == "disable_key":
        keys = acct_client("iam", acct).list_access_keys(UserName=rid.split("/")[-1])["AccessKeyMetadata"]
        st = next((k["Status"] for k in keys if k["AccessKeyId"] == d["access_key_id"]), "Deleted")
        passed, detail = st in ("Inactive", "Deleted"), f"访问密钥 {d['access_key_id']} 状态 {st}"
    elif RUNBOOKS.get(rb) == "contain":
        iam = acct_client("iam", acct)
        kind, name = re.match(r"arn:aws:iam::\d+:(user|role)/(?:.*/)?([^/]+)$", rid).groups()
        if kind == "user":
            names = iam.list_user_policies(UserName=name)["PolicyNames"]
            docs = [iam.get_user_policy(UserName=name, PolicyName=n)["PolicyDocument"] for n in names]
            active = [k for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"] if k["Status"] == "Active"]
            try:
                iam.get_login_profile(UserName=name)
                console = True
            except iam.exceptions.NoSuchEntityException:
                console = False
        else:
            names = iam.list_role_policies(RoleName=name)["PolicyNames"]
            docs = [iam.get_role_policy(RoleName=name, PolicyName=n)["PolicyDocument"] for n in names]
            active, console = [], False
        deny = any(st.get("Effect") == "Deny" for doc in docs for st in (doc.get("Statement") if isinstance(doc.get("Statement"), list) else [doc.get("Statement", {})]))
        passed = deny and not active and not console
        detail = f"拒绝策略={'有' if deny else '无'}；活动访问密钥 {len(active)}；控制台登录={'有' if console else '无'}"
    elif RUNBOOKS.get(rb) == "isolate_ec2":
        inst = acct_client("ec2", acct).describe_instances(InstanceIds=[d["instance_id"]])["Reservations"][0]["Instances"][0]
        groups = [[g["GroupName"] for g in eni["Groups"]] for eni in inst["NetworkInterfaces"]]
        passed = bool(groups) and all(g == ["secloop-isolation"] for g in groups)
        detail = f"实例 {d['instance_id']} 各网卡安全组：{groups}"
    audit("verification", {"incident_key": d["incident_key"], "finding_ref": d["finding_ref"], "recheck": rb, "result": "passed" if passed else "failed",
                           "detail": detail})
    return {"passed": passed, "detail": detail}


def _resolve_related(d, item, note):
    """The incident's own GuardDuty finding and the findings merged into it (correlation) are resolved with it."""
    if "/product/aws/guardduty" in d["finding_ref"]["ProductArn"]:
        archive_guardduty(d["finding_ref"]["Id"])
    for rel in item.get("related") or []:
        ref = {"Id": rel["id"], "ProductArn": rel["product_arn"]}
        try:
            update_finding(ref, note=note, workflow="RESOLVED")
        except Exception as x:  # noqa: BLE001 - the merged finding may be gone; the incident itself is closed
            log.warning("could not resolve merged finding %s: %s", rel["id"], x)
        if rel.get("source") == "guardduty":
            archive_guardduty(rel["id"])


def close(e, _ctx):
    """outcome: remediated | notified | rejected | failed"""
    d, outcome = e["decision"], e["outcome"]
    v = e.get("verification") or {}
    if outcome == "remediated" and v.get("passed"):
        update_finding(d["finding_ref"], note=f"[SecLoop] 已处置并复测通过：{d['remediation']['runbook']}；{v.get('detail', '')}", workflow="RESOLVED")
        item = incidents().get_item(Key={"incident_key": d["incident_key"]}).get("Item") or {}
        snap = item.get("asff")
        archive_own_finding(d["finding_ref"], "PASSED", snapshot=json.loads(snap) if snap else None)
        _resolve_related(d, item, f"[SecLoop] 随事件 {d['incident_key'][:12]} 一并处置完成并复测通过")
        status = "closed"
        _publish(d, "result", f"处置完成，复测通过：{v.get('detail', '')}")
    elif outcome == "remediated":
        update_finding(d["finding_ref"], note=f"[SecLoop] 复测未通过，需人工处理：{v.get('detail', '')}")
        status = "failed"
        _publish(d, "loop", f"复测未通过：{v.get('detail', '')}")
    elif outcome == "rejected":
        update_finding(d["finding_ref"], note="[SecLoop] 审批被拒绝，未执行处置")
        status = "open"
    else:
        status = "open"
    incidents().update_item(Key={"incident_key": d["incident_key"]}, UpdateExpression="SET #s = :s, closed_at = :t",
                            ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":s": status, ":t": now_iso()})
    audit("incident_close", {"incident_key": d["incident_key"], "outcome": outcome, "status": status})
    return {"status": status}


def sync_status(event, _ctx):
    """Security Hub event: a finding was resolved / suppressed / archived outside the pipeline (by a person, or by the provider,
    e.g. Access Analyzer). Close the matching incident so a later recurrence alerts again; cancel a pending approval."""
    out = []
    for f in event.get("detail", {}).get("findings", []):
        wf, rs = f.get("Workflow", {}).get("Status"), f.get("RecordState")
        if wf not in ("RESOLVED", "SUPPRESSED") and rs != "ARCHIVED":
            continue
        key = incident_key_of(f)
        by = (f.get("Note") or {}).get("UpdatedBy", "") if wf in ("RESOLVED", "SUPPRESSED") else f.get("ProductName", "provider")
        prev = close_incident(key, f"manual_{(wf or rs).lower()}" if wf in ("RESOLVED", "SUPPRESSED") else "provider_archived", by or "unknown")
        if prev and prev.get("status") != "closed" and prev.get("approval_status") == "pending" and prev.get("approval_token"):
            try:
                client("stepfunctions").send_task_failure(taskToken=prev["approval_token"], error="Rejected",
                                                          cause=f"finding {wf or rs} outside the pipeline by {by}")
            except Exception:  # noqa: BLE001 - token may already be used / expired
                log.exception("could not cancel pending approval for %s", key)
        out.append({"incident_key": key, "was": prev.get("status") if prev else None, "by": by})
    return {"synced": out}


def loop_failure(e, _ctx):
    err = e.get("error", {})
    f = e.get("finding")
    if f and not e.get("decision"):  # failure caught at the top level: mark the incident failed so a repeat detection reopens it
        key = sha256(f.get("GeneratorId"), (f.get("Resources") or [{}])[0].get("Id"), finding_account(f))
        try:
            incidents().update_item(Key={"incident_key": key}, UpdateExpression="SET #s = :s REMOVE approval_token",
                                    ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":s": "failed"},
                                    ConditionExpression="attribute_exists(incident_key)")
        except Exception:  # noqa: BLE001 - reporting must not fail
            log.exception("could not mark incident %s failed", key)
        audit("incident_close", {"incident_key": key, "outcome": "failed", "error": err.get("Error", "")})
        e = dict(e, decision={"incident_key": key, "priority": "MEDIUM", "title": f.get("Title", "闭环执行失败"), "account": finding_account(f),
                              "region": f.get("Region", REGION), "resource": (f.get("Resources") or [{}])[0].get("Id", "-"),
                              "remediation": {"action": "-"}, "alert": {"when": "immediate"}})
    d = e.get("decision") or {"incident_key": "unknown", "priority": "MEDIUM", "title": "闭环执行失败", "account": ACCOUNT, "region": REGION,
                              "resource": "-", "remediation": {"action": "-"},
                              "alert": {"when": "immediate"}}
    d = dict(d, alert={"when": "immediate"})
    _publish(d, "loop", f"错误：{err.get('Error', '')} {str(err.get('Cause', ''))[:500]}")
    return {"reported": True}
