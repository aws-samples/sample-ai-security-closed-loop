# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""① 汇聚: CloudTrail activity rules (EventBridge), IAM and Identity Center high-privilege scanners -> ASFF -> Security Hub."""
import concurrent.futures
import fnmatch
import json
import os

from . import exposure
from .common import ACCOUNT, REGION, acct_client, audit, client, config, import_findings, in_scope, incidents, log, now_iso, org_accounts, org_enabled, product_arn, reconcile_scan, sha256

ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"


def high_priv_policies(cfg):
    return {p.strip() for p in cfg.get("identityRisk", {}).get("policies", "").split(",") if p.strip()}


def wildcard_admin(doc):
    """True if a policy document allows Action "*" on Resource "*". Accepts dict or JSON string."""
    try:
        d = json.loads(doc) if isinstance(doc, str) else (doc or {})
    except ValueError:
        return False
    stmts = d.get("Statement", [])
    stmts = stmts if isinstance(stmts, list) else [stmts]
    as_list = lambda v: v if isinstance(v, list) else [v]  # noqa: E731
    return any(st.get("Effect") == "Allow" and "*" in as_list(st.get("Action", [])) and "*" in as_list(st.get("Resource", [])) for st in stmts)


def severity_for(matched):
    """AdministratorAccess or wildcard inline -> HIGH; other listed policies (e.g. Bedrock full access) -> MEDIUM."""
    return "HIGH" if any(m == ADMIN_POLICY or m.startswith("inline:") for m in matched) else "MEDIUM"


def permission_set_risk(sso, instance_arn, ps_arn, cfg):
    """High-privilege policies carried by a permission set: managed policies in the list, wildcard inline policy."""
    high, out = high_priv_policies(cfg), []
    for page in sso.get_paginator("list_managed_policies_in_permission_set").paginate(InstanceArn=instance_arn, PermissionSetArn=ps_arn):
        out += [m["Arn"] for m in page["AttachedManagedPolicies"] if m["Arn"] in high]
    if cfg.get("identityRisk", {}).get("inlineWildcard", True):
        inline = sso.get_inline_policy_for_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn).get("InlinePolicy")
        if inline and wildcard_admin(inline):
            out.append("inline:permission-set")
    return out
DETECTOR_EVENTS = {"DeleteDetector", "DisableSecurityHub", "StopConfigurationRecorder", "DeleteAnalyzer"}
TRAIL_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}

# rule -> (ASFF type, title template)
RULE_META = {
    "root_usage":        ("TTPs/Initial Access", "根用户使用：{event}"),
    "root_access_key":   ("TTPs/Persistence", "根用户创建访问密钥"),
    "console_no_mfa":    ("Software and Configuration Checks/AWS Security Best Practices", "控制台登录未使用 MFA：{actor}"),
    "admin_policy":      ("TTPs/Privilege Escalation", "授予高权限策略：{resource}"),
    "access_key_create": ("TTPs/Persistence", "创建 IAM 访问密钥：{resource}"),
    "user_create":       ("TTPs/Persistence", "创建 IAM 用户 / 登录密码：{resource}"),
    "trust_change":      ("TTPs/Privilege Escalation", "修改角色信任策略：{resource}"),
    "mfa_removed":       ("TTPs/Defense Evasion", "停用 / 删除 MFA 设备：{resource}"),
    "sso_admin_assign":  ("TTPs/Privilege Escalation", "Identity Center 分配高权限权限集"),
    "trail_tamper":      ("TTPs/Defense Evasion", "CloudTrail 被停用 / 删除 / 篡改：{resource}"),
    "detector_disable":  ("TTPs/Defense Evasion", "安全服务被关闭：{event}"),
    "bulk_user_create":  ("TTPs/Persistence", "IAM 用户批量创建（疑似凭证泄漏）：{actor}"),
    "sg_open_world":     ("Software and Configuration Checks/AWS Security Best Practices/Network Reachability", "安全组对公网开放：{resource}"),
}


def _iam_principal(rp, acct=ACCOUNT):
    for key, kind in (("userName", "user"), ("roleName", "role"), ("groupName", "group")):
        if rp.get(key):
            return f"arn:aws:iam::{acct}:{kind}/{rp[key]}", {"user": "AwsIamUser", "role": "AwsIamRole", "group": "AwsIamGroup"}[kind]
    return None, None


def _classify(rule, d, acct=ACCOUNT):
    """Return (resource_arn, resource_type, extra_product_fields) if the event really matches the rule, else (None, None, {})."""
    arn, rtype, extra = _classify_inner(rule, d, acct)
    return arn, rtype, extra or {}


def _classify_inner(rule, d, acct):
    rp = d.get("requestParameters") or {}
    name = d.get("eventName", "")
    if rule == "admin_policy":
        cfg = config()
        if rp.get("policyArn") in high_priv_policies(cfg):
            a, t = _iam_principal(rp, acct)
            return a, t, {"secloop/policyArn": rp["policyArn"]}
        if rp.get("policyDocument") and cfg.get("identityRisk", {}).get("inlineWildcard", True) and wildcard_admin(rp["policyDocument"]):
            a, t = _iam_principal(rp, acct)
            return a, t, {"secloop/policyArn": f"inline:{rp.get('policyName', '')}"}
        return None, None, None
    if rule in ("root_usage", "root_access_key"):
        if (d.get("userIdentity") or {}).get("type") != "Root" or d.get("eventType") == "AwsServiceEvent":
            return None, None, None
        if rule == "root_access_key" and name != "CreateAccessKey":
            return None, None, None
        return f"arn:aws:iam::{acct}:root", "AwsAccount", None
    if rule == "console_no_mfa":
        # federated / assumed-role sign-ins always report MFAUsed=No (MFA is enforced by the IdP): only IAM users and root
        if (d.get("userIdentity") or {}).get("type") not in ("IAMUser", "Root"):
            return None, None, None
        if (d.get("additionalEventData") or {}).get("MFAUsed") != "No" or (d.get("responseElements") or {}).get("ConsoleLogin") != "Success":
            return None, None, None
        return (d.get("userIdentity") or {}).get("arn"), "AwsIamUser", None
    if rule == "access_key_create":
        a, t = _iam_principal(rp, acct) if rp.get("userName") else ((d.get("userIdentity") or {}).get("arn"), "AwsIamUser")
        kid = ((d.get("responseElements") or {}).get("accessKey") or {}).get("accessKeyId", "")
        return a, t, {"secloop/accessKeyId": kid} if kid else None
    if rule in ("user_create", "mfa_removed", "trust_change"):
        a, t = _iam_principal(rp, acct)
        return a, t, None
    if rule == "sg_open_world":
        rules, gid = exposure.rules_of_event(d), exposure.group_of_event(d)
        if not rules or not gid:
            return None, None, None
        cls, names = exposure.classify(rules)
        arn = f"arn:aws:ec2:{d.get('awsRegion', REGION)}:{acct}:security-group/{gid}"
        return arn, "AwsEc2SecurityGroup", {"secloop/groupId": gid, "secloop/portClass": cls, "secloop/services": ",".join(names),
                                            "secloop/ports": "; ".join(exposure.port_text(r) for r in rules)[:1000]}
    if rule == "trail_tamper":
        if name not in TRAIL_EVENTS:
            return None, None, None
        n = rp.get("name") or rp.get("trailName") or ""
        arn = n if n.startswith("arn:") else f"arn:aws:cloudtrail:{d.get('awsRegion', REGION)}:{acct}:trail/{n}"
        return arn, "AwsCloudTrailTrail", None
    if rule == "detector_disable":
        if name not in DETECTOR_EVENTS:
            return None, None, None
        src = d.get("eventSource", "").split(".")[0]
        ident = rp.get("analyzerName") or rp.get("detectorId") or rp.get("configurationRecorderName") or "hub"
        return f"arn:aws:{src}:{d.get('awsRegion', REGION)}:{acct}:{ident}", "Other", None
    if rule == "sso_admin_assign":
        ps = rp.get("permissionSetArn", "")
        try:
            matched = permission_set_risk(client("sso-admin"), rp["instanceArn"], ps, config())
        except Exception:  # noqa: BLE001 - classification must not fail the collector
            log.exception("permission set lookup failed")
            matched = []
        if not matched:
            return None, None, None
        return (f"{ps}/{rp.get('targetId')}/{rp.get('principalType')}/{rp.get('principalId')}", "Other",
                {"secloop/policies": ",".join(matched)})
    return None, None, None


def _bulk_user_create(d, cfg):
    """Sliding-window counter: the same IAM user called CreateUser more than N times within M minutes."""
    import datetime
    import os

    import boto3
    from boto3.dynamodb.conditions import Key
    ident = d.get("userIdentity") or {}
    if ident.get("type") != "IAMUser" or d.get("eventName") != "CreateUser":
        return None, None, None
    p = cfg["ingestion"]["params"]["ct_detect"]
    threshold, window = int(p.get("bulkUserThreshold", 10)), int(p.get("bulkUserWindowMin", 5))
    t = datetime.datetime.strptime(d["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    tbl = boto3.resource("dynamodb", region_name=REGION).Table(os.environ["COUNTERS_TABLE"])
    pk = f"bulk_user_create#{ident['arn']}"
    tbl.put_item(Item={"pk": pk, "sk": f"{d['eventTime']}#{d.get('eventID', '')}", "user": (d.get("requestParameters") or {}).get("userName", ""),
                       "ttl": int(t.timestamp()) + 86400})
    since = (t - datetime.timedelta(minutes=window)).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = tbl.query(KeyConditionExpression=Key("pk").eq(pk) & Key("sk").gte(since))["Items"]
    if len(items) <= threshold:
        return None, None, None
    first = min(x["sk"].split("#")[0] for x in items)
    return ident["arn"], "AwsIamUser", {"secloop/count": len(items), "secloop/windowMin": window, "secloop/firstEventTime": first,
                                        "secloop/createdUsers": ",".join(sorted({x["user"] for x in items}))[:1500]}


def report_leak_handler(event, _ctx):
    """Manual report of a suspected leaked credential (scripts/leak-response.sh report).
    Input: {"userName": ..., "since": "YYYY-MM-DDTHH:MMZ" (optional), "lookbackMinutes": N (optional), "reporter": ...}"""
    user, acct = event["userName"], event.get("account") or ACCOUNT
    arn = f"arn:aws:iam::{acct}:user/{user}"
    t = now_iso()
    f = {"SchemaVersion": "2018-10-08", "Id": "secloop-leak-" + sha256(arn, t)[:40], "ProductArn": product_arn(acct), "GeneratorId": "secloop/leak/reported",
         "AwsAccountId": acct, "Types": ["TTPs/Initial Access"], "CreatedAt": t, "UpdatedAt": t, "Severity": {"Label": "CRITICAL"},
         "Title": f"疑似访问密钥泄漏（人工报告）：{user}",
         "Description": f"{event.get('reporter', 'unknown')} 报告 IAM 用户 {user} 的凭证可能已泄漏。" + (f"起始时间 {event['since']}。" if event.get("since") else ""),
         "Resources": [{"Type": "AwsIamUser", "Id": arn, "Region": REGION}],
         "ProductFields": {"secloop/source": "leak_report", "secloop/layer": "1", "secloop/rule": "leak_reported", "secloop/actor": arn,
                           "secloop/since": event.get("since", ""), "secloop/lookbackMinutes": str(event.get("lookbackMinutes", "")),
                           "secloop/reporter": event.get("reporter", "")},
         "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"}}
    import_findings([f])
    audit("collector_run", {"collector": "leak_report", "finding_id": f["Id"], "user": user, "reporter": event.get("reporter", "")})
    return {"imported": 1, "id": f["Id"]}


def ct_handler(event, _ctx):
    """EventBridge target. Input: {"rule": <id>, "event": <CloudTrail event via EventBridge>}."""
    cfg = config()
    rule, ev = event["rule"], event["event"]
    d = ev.get("detail", {})
    rc = cfg["ingestion"]["ctRules"].get(rule, {})
    if not cfg["ingestion"]["sources"].get("ct_detect") or not rc.get("on"):
        log.info("rule %s disabled in config", rule)
        return {"imported": 0}
    acct = str(d.get("recipientAccountId") or ev.get("account") or ACCOUNT)   # member events arrive through the organization bus
    if not in_scope(acct, cfg):
        log.info("account %s is not in the organization scope: event ignored", acct)
        return {"imported": 0, "reason": "account not in scope"}
    if rule == "bulk_user_create":
        arn, rtype, extra = _bulk_user_create(d, cfg)
        extra = extra or {}
    else:
        arn, rtype, extra = _classify(rule, d, acct)
    if not arn:
        log.info("event %s does not match rule %s", d.get("eventID"), rule)
        return {"imported": 0}
    actor = (d.get("userIdentity") or {}).get("arn", "unknown")
    atype, title = RULE_META[rule]
    region = d.get("awsRegion", REGION)
    t = now_iso()
    finding = {
        "SchemaVersion": "2018-10-08",
        "Id": "secloop-ct-" + sha256(rule, arn, region)[:40],
        "ProductArn": product_arn(acct),
        "GeneratorId": f"secloop/ct/{rule}",
        "AwsAccountId": acct,
        "Types": [atype],
        "CreatedAt": t, "UpdatedAt": t,
        "FirstObservedAt": d.get("eventTime", t), "LastObservedAt": d.get("eventTime", t),
        "Severity": {"Label": cfg.get("risk", {}).get("labels", {}).get("ct:" + rule, "MEDIUM")},
        "Title": title.format(event=d.get("eventName"), actor=actor.split("/")[-1], resource=arn.split("/")[-1])[:256]
                 + (f"（{extra['secloop/windowMin']} 分钟内 {extra['secloop/count']} 次 CreateUser）" if rule == "bulk_user_create" else ""),
        "Description": (f"CloudTrail 事件 {d.get('eventSource')}:{d.get('eventName')}，调用者 {actor}，"
                        f"来源 IP {d.get('sourceIPAddress')}，时间 {d.get('eventTime')}。规则：{rule}。")[:1024],
        "Resources": [{"Type": rtype, "Id": arn, "Region": region}],
        "ProductFields": {"secloop/source": "ct_detect", "secloop/layer": "1" if rule not in ("trail_tamper", "detector_disable") else "2",
                          "secloop/rule": rule, "secloop/eventId": d.get("eventID", ""), "secloop/eventName": d.get("eventName", ""),
                          "secloop/actor": actor, "secloop/sourceIp": str(d.get("sourceIPAddress", "")), **{k: str(v) for k, v in extra.items()}},
        "RecordState": "ACTIVE",
        "Workflow": {"Status": "NEW"},
    }
    sh = client("securityhub")
    prev = sh.get_findings(Filters={"Id": [{"Value": finding["Id"], "Comparison": "EQUALS"}]})["Findings"]
    import_findings([finding])
    log.info("imported %s for %s", finding["Id"], arn)
    # recurrence: Security Hub keeps the customer-set Workflow on re-import, so a closed/failed incident would never re-enter
    # the pipeline. Reset to NEW only when no incident is open (open incidents are deduplicated by triage).
    if prev and prev[0].get("Workflow", {}).get("Status") != "NEW" and prev[0].get("RecordState") == "ACTIVE":
        key = sha256(finding["GeneratorId"], arn, finding["AwsAccountId"])
        cur = incidents().get_item(Key={"incident_key": key}).get("Item")
        if not cur or cur.get("status") in ("closed", "failed"):
            sh.batch_update_findings(FindingIdentifiers=[{"Id": finding["Id"], "ProductArn": finding["ProductArn"]}],
                                     Workflow={"Status": "NEW"}, Note={"Text": f"[SecLoop] 再次发生：{d.get('eventID')}", "UpdatedBy": "secloop"})
            log.info("recurrence: reset workflow to NEW for %s", finding["Id"])
    return {"imported": 1, "id": finding["Id"]}


def _finding(fid, gen, rule, source, title, desc, rtype, rid, sev, fields, account=None):
    t, acct = now_iso(), account or ACCOUNT
    return {"SchemaVersion": "2018-10-08", "Id": fid, "ProductArn": product_arn(acct), "GeneratorId": gen, "AwsAccountId": acct,
            "Types": ["Software and Configuration Checks/AWS Security Best Practices"], "CreatedAt": t, "UpdatedAt": t,
            "Severity": {"Label": sev}, "Title": title[:256], "Description": desc[:1024],
            "Resources": [{"Type": rtype, "Id": rid, "Region": REGION}],
            "ProductFields": {"secloop/source": source, "secloop/layer": "1", "secloop/rule": rule, **{k: str(v)[:2000] for k, v in fields.items()}},
            "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"}}


def idc_handler(_event, _ctx):
    """Scheduled Identity Center scan: users / groups assigned a permission set that carries a high-privilege policy.

    Runs in the organization management account or the IAM Identity Center delegated administrator account.
    Accounts are enumerated per permission set (ListAccountsForProvisionedPermissionSet), so no Organizations API is needed."""
    cfg = config()
    if not cfg["ingestion"]["sources"].get("idc_scan"):
        return {"imported": 0, "reason": "disabled"}
    sso, ids = client("sso-admin"), client("identitystore")
    inst = sso.list_instances().get("Instances", [])
    if not inst:
        return {"imported": 0, "reason": "no Identity Center instance (skipped)"}
    ia, store = inst[0]["InstanceArn"], inst[0]["IdentityStoreId"]
    try:
        ps_arns = [p for page in sso.get_paginator("list_permission_sets").paginate(InstanceArn=ia) for p in page["PermissionSets"]]
    except sso.exceptions.ValidationException as e:
        # account instances have no permission sets: prerequisite = organization instance
        audit("collector_run", {"collector": "idc_scan", "findings": 0, "skipped": "account instance", "detail": str(e)[:300]})
        return {"imported": 0, "reason": "account instance of Identity Center: permission sets not supported (needs organization instance)"}
    expand = True   # always list the users of an assigned group
    users = {}

    def user_name(uid):
        if uid not in users:
            try:
                users[uid] = ids.describe_user(IdentityStoreId=store, UserId=uid).get("UserName", uid)
            except Exception:  # noqa: BLE001
                users[uid] = uid
        return users[uid]

    findings, skipped = [], {}
    for ps in ps_arns:
        matched = permission_set_risk(sso, ia, ps, cfg)
        if not matched:
            continue
        psname = sso.describe_permission_set(InstanceArn=ia, PermissionSetArn=ps)["PermissionSet"]["Name"]
        accts = [a for page in sso.get_paginator("list_accounts_for_provisioned_permission_set").paginate(InstanceArn=ia, PermissionSetArn=ps)
                 for a in page["AccountIds"] if in_scope(a, cfg)]
        for acct in accts:
            try:
                assignments = [a for page in sso.get_paginator("list_account_assignments").paginate(InstanceArn=ia, AccountId=acct, PermissionSetArn=ps)
                               for a in page["AccountAssignments"]]
            except Exception as e:  # noqa: BLE001 - e.g. a delegated administrator may not read the management account's assignments
                skipped[acct] = str(e)[:200]
                continue
            for a in assignments:
                ptype, pid = a["PrincipalType"], a["PrincipalId"]
                members = []
                if ptype == "USER":
                    pname = user_name(pid)
                else:
                    try:
                        pname = ids.describe_group(IdentityStoreId=store, GroupId=pid).get("DisplayName", pid)
                    except Exception:  # noqa: BLE001
                        pname = pid
                    if expand:
                        for mp in ids.get_paginator("list_group_memberships").paginate(IdentityStoreId=store, GroupId=pid):
                            members += [user_name(m["MemberId"]["UserId"]) for m in mp["GroupMemberships"] if "UserId" in m.get("MemberId", {})]
                rid = f"{ps}/{acct}/{ptype}/{pid}"
                who = f"{'用户' if ptype == 'USER' else '组'} {pname}"
                findings.append(_finding(
                    "secloop-idc-" + sha256(rid)[:40], "secloop/idc/high_priv_assignment", "idc_high_priv", "idc_scan",
                    f"Identity Center 高权限分配：{who} → {psname} @ {acct}",
                    f"{who} 在账号 {acct} 被分配权限集 {psname}，其中包含高权限策略：{', '.join(matched)}。" + (f"组成员：{', '.join(members)}。" if members else ""),
                    "Other", rid, severity_for(matched),
                    {"secloop/permissionSet": psname, "secloop/policies": ",".join(matched), "secloop/principal": pname,
                     "secloop/principalType": ptype, "secloop/members": ",".join(members), "secloop/exposure": "public"}))
    if findings:
        import_findings(findings)
    archived = 0
    # an account that could not be read must not have its earlier findings archived as resolved
    if not skipped and (high_priv_policies(cfg) or cfg.get("identityRisk", {}).get("inlineWildcard")):
        archived = reconcile_scan("secloop/idc/high_priv_assignment", {f["Id"] for f in findings}, "idc_scan")
    audit("collector_run", {"collector": "idc_scan", "findings": len(findings), "archived": archived, "finding_ids": [f["Id"] for f in findings],
                            "skipped_accounts": skipped})
    return {"imported": len(findings), "archived": archived, "skipped_accounts": skipped}


def _trust_exposure(doc, acct=ACCOUNT):
    """public if a role can be assumed from outside this account (other accounts, *, federation), else internal."""
    try:
        d = json.loads(doc) if isinstance(doc, str) else (doc or {})
    except ValueError:
        return "public"
    for st in (d.get("Statement") or []):
        if st.get("Effect") != "Allow":
            continue
        pr = st.get("Principal", {})
        if pr == "*":
            return "public"
        if pr.get("Federated"):
            return "public"
        aws = pr.get("AWS", [])
        for a in (aws if isinstance(aws, list) else [aws]):
            if a == "*" or (acct not in a):
                return "public"
    return "internal"


def iam_handler(_event, _ctx):
    """Scheduled IAM scan: users / roles / groups with a high-privilege policy attached (managed in the list,
    or inline / customer-managed policy allowing Action * on Resource *). Users inheriting via a group are listed on the group finding.
    Organization mode: every active account, through its secloop-org-member role."""
    cfg = config()
    if not cfg["ingestion"]["sources"].get("iam_scan"):
        return {"imported": 0, "reason": "disabled"}
    accounts = org_accounts(cfg) if org_enabled(cfg) else [ACCOUNT]
    total, archived, failed = 0, 0, {}
    for acct in accounts:
        try:
            n, a = _scan_iam_account(cfg, acct)
            total, archived = total + n, archived + a
        except Exception as e:  # noqa: BLE001 - one account (e.g. member role not deployed yet) must not stop the others
            log.exception("iam scan failed for %s", acct)
            failed[acct] = str(e)[:200]
    audit("collector_run", {"collector": "iam_scan", "accounts": len(accounts), "findings": total, "archived": archived, "failed": failed})
    return {"imported": total, "archived": archived, "accounts": len(accounts), "failed": failed}


def _scan_iam_account(cfg, acct):
    iam = acct_client("iam", acct)
    high, inline_ok = high_priv_policies(cfg), cfg.get("identityRisk", {}).get("inlineWildcard", True)
    # service-linked / SSO roles (Identity Center scan) / our member roles / organization access roles (removing their admin breaks
    # StackSets and management-account access, so they are reported by the Identity Center / organization review, not remediated here)
    excl = ["AWSServiceRoleFor*", "AWSReservedSSO_*", "secloop-org-*", "OrganizationAccountAccessRole", "stacksets-exec-*", "AWSControlTowerExecution"]
    users, groups, roles, local = [], [], [], {}
    for page in iam.get_paginator("get_account_authorization_details").paginate(Filter=["User", "Role", "Group", "LocalManagedPolicy"]):
        users += page.get("UserDetailList", [])
        groups += page.get("GroupDetailList", [])
        roles += page.get("RoleDetailList", [])
        for pol in page.get("Policies", []):
            doc = next((v["Document"] for v in pol.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
            local[pol["Arn"]] = wildcard_admin(doc) if inline_ok else False

    def risky(entity, inline_key):
        hits = [m["PolicyArn"] for m in entity.get("AttachedManagedPolicies", []) if m["PolicyArn"] in high or local.get(m["PolicyArn"])]
        if inline_ok:
            hits += [f"inline:{p['PolicyName']}" for p in entity.get(inline_key, []) if wildcard_admin(p.get("PolicyDocument"))]
        return hits

    members = {g["GroupName"]: [] for g in groups}
    for u in users:
        for g in u.get("GroupList", []):
            members.setdefault(g, []).append(u["UserName"])
    findings = []

    def emit(kind, name, arn, rtype, policy, exposure, extra=""):
        findings.append(_finding(
            "secloop-iam-" + sha256(arn, policy)[:40], "secloop/iam/high_priv_policy", "iam_high_priv", "iam_scan",
            f"IAM 高权限：{kind} {name} 附加 {policy.split('/')[-1]}" + (f" @ {acct}" if acct != ACCOUNT else ""),
            f"账号 {acct}：{kind} {name} 附加了高权限策略 {policy}。{extra}", rtype, arn, severity_for([policy]),
            {"secloop/policyArn": policy, "secloop/principalType": kind, "secloop/exposure": exposure}, account=acct))

    for u in users:
        if any(fnmatch.fnmatch(u["UserName"], p) for p in excl):
            continue
        hits = risky(u, "UserPolicyList")
        if not hits:
            continue
        keys = [k for k in iam.list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"] if k["Status"] == "Active"]
        try:
            iam.get_login_profile(UserName=u["UserName"])
            console = True
        except iam.exceptions.NoSuchEntityException:
            console = False
        exposure = "public" if keys or console else "internal"
        cred = f"凭证：{'控制台密码' if console else ''}{' ' if console and keys else ''}{f'{len(keys)} 个活动访问密钥' if keys else ''}" if exposure == "public" else "凭证：无（无密码、无活动访问密钥）"
        for h in hits:
            emit("用户", u["UserName"], u["Arn"], "AwsIamUser", h, exposure, cred + "。")
    for r in roles:
        if r.get("Path", "").startswith("/aws-service-role/") or any(fnmatch.fnmatch(r["RoleName"], p) for p in excl):
            continue
        hits = risky(r, "RolePolicyList")
        exposure = _trust_exposure(r.get("AssumeRolePolicyDocument"), acct)
        for h in hits:
            emit("角色", r["RoleName"], r["Arn"], "AwsIamRole", h, exposure,
                 "可被本账号以外的主体扮演。" if exposure == "public" else "只能被本账号主体或 AWS 服务扮演。")
    for g in groups:
        if any(fnmatch.fnmatch(g["GroupName"], p) for p in excl):
            continue
        hits = risky(g, "GroupPolicyList")
        for h in hits:
            m = members.get(g["GroupName"], [])
            emit("组", g["GroupName"], g["Arn"], "AwsIamGroup", h, "public" if m else "internal", f"组成员（经组继承该权限）：{', '.join(m) or '无'}。")
    if findings:
        import_findings(findings)
    archived = 0
    if high or inline_ok:
        archived = reconcile_scan("secloop/iam/high_priv_policy", {f["Id"] for f in findings}, "iam_scan", account=acct)
    return len(findings), archived


# ---------------------------------------------------------------- Security Hub standards of the managed accounts
FSBP = "aws-foundational-security-best-practices/v/1.0.0"


def _std_name(arn):
    """arn:aws:securityhub:<region>::standards/<name>/v/<version> or arn:aws:securityhub:::ruleset/<name>/v/<version> -> "<name> v<version>"."""
    path = arn.split(":", 5)[-1].split("/", 1)[-1]
    name, _, ver = path.partition("/v/")
    return f"{name} v{ver}" if ver else name


def org_standards_handler(event, _ctx):
    """Invoked asynchronously by the console API (organization page). {"enable": [account IDs]} enables FSBP in those of them that
    are managed and have no standard enabled; without it, only reports. IAM.x controls need a standard: an account added to
    Security Hub as a member does not necessarily get the default standards (only new accounts under auto-enable do).
    The result is written to s3://<artifacts>/org/standards.json for the console (a large organization takes longer than the
    API's 30 s)."""
    try:
        out = _org_standards(event)
    except Exception as e:  # noqa: BLE001 - the console shows the error instead of waiting forever
        log.exception("standards check failed")
        out = {"error": str(e)[:300]}
    out = dict(out, generated=now_iso(), requested=event.get("requested", ""), enabled=sorted(event.get("enable") or []))
    client("s3").put_object(Bucket=os.environ["ARTIFACTS_BUCKET"], Key="org/standards.json", ContentType="application/json",
                            Body=json.dumps(out, ensure_ascii=False).encode())
    return out


def _org_standards(event):
    cfg = config()
    if not org_enabled(cfg):
        return {"error": "组织管理未开启"}
    managed = org_accounts(cfg)
    mgmt = (cfg.get("organization") or {}).get("managementAccount", "")
    enable = {str(a) for a in event.get("enable") or []} & set(managed)
    fsbp_arn = f"arn:aws:securityhub:{REGION}::standards/{FSBP}"
    def check(acct):
        row = {"account": acct, "standards": [], "fsbp": False}
        if acct == mgmt and acct != ACCOUNT:   # the management account is not a StackSet target: no member role there
            return dict(row, error="管理账号不在 StackSet 目标内，请在管理账号的 Security Hub 中检查")
        try:
            sh = acct_client("securityhub", acct)
            subs = [x for x in sh.get_enabled_standards().get("StandardsSubscriptions", []) if x.get("StandardsStatus") != "DELETING"]
            row["standards"] = sorted(_std_name(x["StandardsArn"]) for x in subs)
            row["fsbp"] = any(x["StandardsArn"].endswith(FSBP) for x in subs)
            if acct in enable and not subs:
                sh.batch_enable_standards(StandardsSubscriptionRequests=[{"StandardsArn": fsbp_arn}])
                row.update(enabled=True, fsbp=True, standards=[_std_name(fsbp_arn)])
                audit("prerequisite", {"account": acct, "action": "enable_standard", "standard": FSBP, "by": event.get("caller", "")})
        except Exception as e:  # noqa: BLE001 - e.g. member role not deployed yet, or Security Hub not enabled in the account
            row["error"] = str(e)[:200]
        return row
    client("sts"), client("securityhub")   # create the shared clients before the threads (client creation is not thread-safe)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:   # the console API waits at most ~30 s (API Gateway)
        rows = list(ex.map(check, managed))
    return {"accounts": rows}


# ---------------------------------------------------------------- public exposure: security groups open to 0.0.0.0/0 or ::/0
def exposure_handler(event, _ctx):
    """Scheduled (or console "立即扫描"): security groups with public ingress and the resources using them, per managed account.
    Writes a snapshot for the console page (s3://<artifacts>/exposure/latest.json) and one Security Hub finding per open group
    that is used by a resource; findings of groups that were fixed are archived (reconcile)."""
    cfg = config()
    if not cfg["ingestion"]["sources"].get("exposure_scan") and not (event or {}).get("manual"):
        return {"imported": 0, "reason": "disabled"}
    accounts = org_accounts(cfg) if org_enabled(cfg) else [ACCOUNT]
    groups, failed, total, archived = [], {}, 0, 0

    def read(acct):   # read-only Describe calls: in parallel (large organizations within the Lambda timeout)
        try:
            return acct, exposure.scan(acct_client("ec2", acct), acct, REGION), None
        except Exception as e:  # noqa: BLE001 - one account (e.g. member role not deployed yet) must not stop the others
            log.exception("exposure scan failed for %s", acct)
            return acct, None, str(e)[:200]
    client("sts"), client("ec2")   # create the shared clients before the threads (client creation is not thread-safe)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        results = list(ex.map(read, accounts))
    for acct, found, err in results:   # findings and reconciliation: one account at a time
        if err is not None:
            failed[acct] = err
            continue
        groups += found
        findings = [_exposure_finding(g) for g in found if g["resources"]]
        if findings:
            import_findings(findings)
        total += len(findings)
        archived += reconcile_scan("secloop/exposure/public_sg", {f["Id"] for f in findings}, "exposure_scan", account=acct)
    snap = {"generated": now_iso(), "region": REGION, "accounts": accounts, "failed": failed, "groups": groups}
    client("s3").put_object(Bucket=os.environ["ARTIFACTS_BUCKET"], Key="exposure/latest.json", ContentType="application/json",
                            Body=json.dumps(snap, ensure_ascii=False).encode())
    audit("collector_run", {"collector": "exposure_scan", "accounts": len(accounts), "groups": len(groups), "findings": total,
                            "archived": archived, "failed": failed})
    return {"groups": len(groups), "imported": total, "archived": archived, "failed": failed}


def _exposure_finding(g):
    res = g["resources"]
    pub = [r for r in res if r["publicIp"] or r["ipv6"]]
    ports = "; ".join(r["text"] for r in g["rules"])
    what = "、".join(sorted({r["type"] for r in res}))
    sev = {"sensitive": "HIGH", "open": "MEDIUM", "web": "LOW"}.get(g["level"], "LOW")
    arn = f"arn:aws:ec2:{g['region']}:{g['account']}:security-group/{g['groupId']}"
    return _finding(
        "secloop-exp-" + sha256(arn)[:40], "secloop/exposure/public_sg", "exposure_public", "exposure_scan",
        f"安全组对公网开放：{g['groupId']}（{g['groupName']}）· {ports}"[:256],
        (f"账号 {g['account']}：安全组 {g['groupId']}（{g['groupName']}，VPC {g['vpcId']}）允许来自 0.0.0.0/0 或 ::/0 的入站：{ports}。"
         f"使用它的资源 {len(res)} 个（{what}），其中有公网地址的 {len(pub)} 个"
         + (f"：{', '.join((r['id'] + ' ' + (r['publicIp'] or ','.join(r['ipv6']))) for r in pub[:5])}" if pub else "") + "。")[:1024],
        "AwsEc2SecurityGroup", arn, sev,
        {"secloop/groupId": g["groupId"], "secloop/portClass": g["portClass"], "secloop/level": g["level"], "secloop/services": ",".join(g["services"]),
         "secloop/ports": ports[:1000], "secloop/resources": str(len(res)), "secloop/publicResources": str(len(pub)),
         "secloop/exposure": "public" if pub else "internal"}, account=g["account"])
