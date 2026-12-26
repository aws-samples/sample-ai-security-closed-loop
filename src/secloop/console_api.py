# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Console API (behind API Gateway HTTP API + Cognito JWT authorizer).

Routes (all require a valid Cognito access token, checked by API Gateway before this code runs):
  GET  /api/status        stack status, caller, whether the caller may update
  GET  /api/config        config.json currently deployed (AppConfig)
  GET  /api/dashboard     read-only dashboard data
  GET  /api/org/standards   latest Security Hub standards check of the managed accounts; POST /api/org/standards/check starts a check;
                            POST /api/org/standards {"accounts": [...]} enables FSBP where none (SecLoopAdmin); both asynchronous (202)
  GET  /api/exposure      latest public exposure scan (security groups open to 0.0.0.0/0 or ::/0); POST /api/exposure/scan (SecLoopAdmin)
  GET  /api/cost          this month's cost of the SecLoop services (cached 1 h); POST /api/cost/refresh (SecLoopAdmin) refreshes it
  POST /api/apply         {"config": {...}}  -> regenerate the template and update the main stack   (group SecLoopAdmin)
  GET  /api/apply/status  stack status + recent events

The update runs as a dedicated CloudFormation service role (CFN_ROLE_ARN); this function can only pass that role to
CloudFormation and write templates under templates/ in the artifact bucket.
"""
import base64
import contextlib
import io
import json
import os
import re
import runpy
import sys
import tempfile
import time

from botocore.exceptions import ClientError

from .common import ACCOUNT, REGION, audit, client, finding_account, gd_band, in_scope, log, org_scope
from .cost import month_cost

STACK = os.environ.get("MAIN_STACK", "secloop")
CFN_ROLE = os.environ.get("CFN_ROLE_ARN", "")
ADMIN_GROUP, VIEW_GROUPS = "SecLoopAdmin", {"SecLoopAdmin", "SecLoopViewer"}
SEV_TO_LABEL = {"CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFORMATIONAL": "LOW"}
LEGACY = {"P1": "HIGH", "P2": "HIGH", "P3": "MEDIUM", "P4": "LOW"}
BUILDER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build_template.py")


def _resp(code, body):
    return {"statusCode": code, "headers": {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
            "body": json.dumps(body, ensure_ascii=False, default=str)}


def _caller(event):
    claims = (((event.get("requestContext") or {}).get("authorizer") or {}).get("jwt") or {}).get("claims") or {}
    raw = claims.get("cognito:groups", "")
    groups = set(raw if isinstance(raw, list) else raw.strip("[]").replace(",", " ").split())
    # SecLoopAccount-<account ID>: read-only, limited to those accounts (dashboard only). SecLoopAdmin / SecLoopViewer see every account.
    scoped = sorted({g.split("-", 1)[1] for g in groups if re.fullmatch(r"SecLoopAccount-\d{12}", g)})
    return {"user": claims.get("username") or claims.get("sub", ""), "groups": sorted(groups),
            "accounts": None if VIEW_GROUPS & groups else (scoped or None)}


def _stack():
    s = client("cloudformation").describe_stacks(StackName=STACK)["Stacks"][0]
    return s, {o["OutputKey"]: o["OutputValue"] for o in s.get("Outputs", [])}


def _deployed_config(out):
    ac = client("appconfigdata")
    tok = ac.start_configuration_session(ApplicationIdentifier=out["AppConfigApp"], EnvironmentIdentifier=out["AppConfigEnv"],
                                         ConfigurationProfileIdentifier=out["AppConfigProfile"])["InitialConfigurationToken"]
    return json.loads(ac.get_latest_configuration(ConfigurationToken=tok)["Configuration"].read() or b"{}")


def _check_config(cfg):
    for k in ("ingestion", "analysis", "risk", "notify", "routing", "audit"):
        if not isinstance(cfg.get(k), dict):
            raise ValueError(f"config.{k} 缺失")
    if set(cfg["risk"].get("labels", {}).values()) - {"HIGH", "MEDIUM", "LOW"}:
        raise ValueError("risk.labels 只能是 HIGH / MEDIUM / LOW")
    if len(json.dumps(cfg)) > 500_000:
        raise ValueError("config 过大")


def _build_template(cp, bucket, key, tp):
    """Run the packaged build_template.py in-process (no child process); it reads its arguments from sys.argv."""
    argv = sys.argv
    sys.argv = [BUILDER, cp, bucket, key, tp]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(BUILDER, run_name="__main__")
    finally:
        sys.argv = argv


def apply(cfg, caller, org=None):
    """org=None: keep the deployed organization block (only /api/org changes it, so a stale page cannot turn it off)."""
    _check_config(cfg)
    s, out = _stack()
    if s["StackStatus"].endswith("_IN_PROGRESS"):
        return 409, {"error": f"栈正在更新（{s['StackStatus']}），请稍后再试"}
    bucket, key = out["CodeS3Bucket"], out["CodeS3Key"]
    cfg = {k: v for k, v in cfg.items() if k != "estimates"}
    cfg["organization"] = org if org is not None else (_deployed_config(out).get("organization") or {"enabled": False})
    with tempfile.TemporaryDirectory() as d:
        cp, tp = os.path.join(d, "config.json"), os.path.join(d, "template.json")
        json.dump(cfg, open(cp, "w", encoding="utf-8"), ensure_ascii=False)
        try:
            _build_template(cp, bucket, key, tp)
        except (Exception, SystemExit) as e:   # noqa: BLE001 - reported to the console user
            return 400, {"error": "生成模板失败：" + f"{type(e).__name__}: {e}"[-400:]}
        tkey = f"templates/{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.json"
        client("s3").upload_file(tp, bucket, tkey)
    params = [{"ParameterKey": x["ParameterKey"], "UsePreviousValue": True} for x in s.get("Parameters", [])]
    try:
        client("cloudformation").update_stack(StackName=STACK, TemplateURL=f"https://{bucket}.s3.{REGION}.amazonaws.com/{tkey}",
                                              Parameters=params, Capabilities=["CAPABILITY_NAMED_IAM"], RoleARN=CFN_ROLE)
    except ClientError as e:
        if "No updates are to be performed" in str(e):
            return 200, {"state": "unchanged", "message": "配置与当前栈一致，无需更新"}
        raise
    audit("config_change", {"changed_by": caller["user"], "stack": STACK, "template_s3": f"s3://{bucket}/{tkey}"})
    return 202, {"state": "running"}


def apply_status():
    s, _ = _stack()
    ev = client("cloudformation").describe_stack_events(StackName=STACK)["StackEvents"][:15]
    st = s["StackStatus"]
    state = "running" if st.endswith("_IN_PROGRESS") else "succeeded" if st in ("UPDATE_COMPLETE", "CREATE_COMPLETE") else "failed"
    return {"state": state, "stackStatus": st, "log": "\n".join(f"{e['Timestamp']:%H:%M:%S} {e['LogicalResourceId']} {e['ResourceStatus']} {e.get('ResourceStatusReason', '')}"
                                                             for e in ev)}


# ---------------------------------------------------------------- dashboard (read-only)
def _findings(filters, limit=2000):
    out, tok = [], None
    while len(out) < limit:
        kw = {"Filters": filters, "MaxResults": 100, **({"NextToken": tok} if tok else {})}
        r = client("securityhub").get_findings(**kw)
        out += r["Findings"]
        tok = r.get("NextToken")
        if not tok:
            break
    return out


def _row(f, source):
    udf, pf = f.get("UserDefinedFields") or {}, f.get("ProductFields") or {}
    rule = udf.get("secloop_rule")
    if not rule:
        cid = (f.get("Compliance") or {}).get("SecurityControlId", "")
        rule = (("cspm:" + cid.replace(".", "_")) if cid.startswith("IAM.") else ("ct:" + pf["secloop/rule"]) if pf.get("secloop/rule")
                else ("gd:" + gd_band(f)) if source == "guardduty" else source)
    return {"source": source, "rule": rule, "label": udf.get("secloop_label") or SEV_TO_LABEL.get((f.get("Severity") or {}).get("Label"), "LOW"),
            "triaged": bool(udf.get("secloop_incident") or udf.get("secloop_label")), "workflow": (f.get("Workflow") or {}).get("Status", ""),
            "account": finding_account(f)}


def _dashboard_scope(viewer, errors):
    """Which accounts the dashboard shows: the pipeline's own scope (common.in_scope: a Security Hub administrator also sees
    findings of accounts SecLoop does not manage), narrowed to an account-scoped viewer's accounts.
    Returns (allowed(account) -> bool, sorted scope list or None = every account). Fails closed for account-scoped viewers."""
    try:
        cfg = {"organization": _deployed_config(_stack()[1]).get("organization") or {}}
    except Exception as e:  # noqa: BLE001
        errors.append(f"配置: {str(e)[:200]}")
        if viewer:   # never widen an account-scoped viewer to every account because the configuration could not be read
            return (lambda a: str(a) in set(viewer)), sorted(viewer)
        return (lambda a: True), None
    allowed = (lambda a: in_scope(a, cfg) and (not viewer or str(a) in set(viewer)))
    scope = {ACCOUNT} if not cfg["organization"].get("enabled") else org_scope(cfg)
    if viewer:
        scope = set(viewer) & scope if scope is not None else set(viewer)
    return allowed, (sorted(scope) if scope is not None else None)


def dashboard(viewer=None):
    """viewer: None = every account; otherwise the account IDs an account-scoped read-only user may see."""
    errors, findings, incidents, execs = [], [], [], []
    allowed, scope = _dashboard_scope(viewer, errors)
    eq = lambda v: [{"Comparison": "EQUALS", "Value": v}]  # noqa: E731
    base = {"RecordState": eq("ACTIVE"), "WorkflowStatus": eq("NEW") + eq("NOTIFIED")}
    queries = {"secloop": {"GeneratorId": [{"Comparison": "PREFIX", "Value": "secloop/"}]},   # every account (organization mode included)
               "access_analyzer": {"ProductName": eq("IAM Access Analyzer")},
               "iam_controls": {"ComplianceSecurityControlId": [{"Comparison": "PREFIX", "Value": "IAM."}], "ComplianceStatus": eq("FAILED")},
               "guardduty": {"ProductName": eq("GuardDuty")}}
    for src, flt in queries.items():
        try:
            findings += [_row(f, src) for f in _findings(dict(flt, **base)) if allowed(finding_account(f))]
        except Exception as e:  # noqa: BLE001
            errors.append(f"Security Hub {src}: {str(e)[:200]}")
    try:
        tbl, kw = client("dynamodb"), {"TableName": os.environ["INCIDENTS_TABLE"],
                                        "ProjectionExpression": "incident_key, #s, priority, #r, title, first_seen, last_seen, closed_at, closed_by, occurrences, approval_status, decision",
                                        "ExpressionAttributeNames": {"#s": "status", "#r": "rule"}}
        while True:
            r = tbl.scan(**kw)
            for it in r["Items"]:
                x = {k: next(iter(v.values())) for k, v in it.items()}
                dec = {}
                try:
                    dec = json.loads(x.pop("decision", "") or "{}")
                except ValueError:
                    pass
                if not x.get("rule"):
                    rr = dec.get("label_rule") or dec.get("rule") or ""
                    x["rule"] = rr.replace(".", "_") if rr.startswith("cspm:") else rr
                if x.get("status") not in ("closed", "failed"):
                    x.pop("closed_at", None); x.pop("closed_by", None)
                x["account"] = dec.get("account", "")
                if not allowed(x["account"]):
                    continue
                x["key"] = x.pop("incident_key", "")[:16]
                x["label"] = LEGACY.get(x.get("priority"), x.get("priority", "LOW"))
                x["occurrences"] = int(x.get("occurrences") or 1)
                incidents.append(x)
            if "LastEvaluatedKey" not in r:
                break
            kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
    except Exception as e:  # noqa: BLE001
        errors.append(f"事件表: {str(e)[:200]}")
    try:
        if viewer:   # executions are not attributed to an account
            raise LookupError
        arn = f"arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:secloop-pipeline"
        execs = [{"name": x["name"], "status": x["status"], "start": x.get("startDate"), "stop": x.get("stopDate")}
                 for x in client("stepfunctions").list_executions(stateMachineArn=arn, maxResults=200)["executions"]]
    except LookupError:
        pass
    except Exception as e:  # noqa: BLE001
        errors.append(f"Step Functions: {str(e)[:200]}")
    return {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "account": ACCOUNT, "region": REGION, "stack": STACK,
            "scope": scope, "findings": findings, "incidents": incidents, "executions": execs, "errors": errors}


_COST = {"at": 0.0, "data": None}


def month_cost_cached(force=False):
    """Cost Explorer charges 0.01 USD per request (two per estimate) and its data is updated only a few times a day:
    keep the result for an hour; an administrator can force a refresh, at most once a minute."""
    age = time.time() - _COST["at"]
    if not _COST["data"] or age > 3600 or (force and age > 60):
        try:
            _COST["data"] = month_cost(client("ce"))   # Cost Explorer endpoint is us-east-1 (the stack Region)
        except ClientError as e:
            return {"error": f"Cost Explorer 不可用：{e.response['Error']['Code']}（新账号需先在控制台打开一次 Cost Explorer）"}
        _COST["at"] = time.time()
    return dict(_COST["data"], cachedAt=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_COST["at"])))


# ---------------------------------------------------------------- organization mode
def _org():
    """Organization facts for this account; None when the account is not in an organization."""
    o = client("organizations")
    try:
        org = o.describe_organization()["Organization"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AWSOrganizationsNotInUseException", "AccessDeniedException"):
            return None
        raise
    res = {"orgId": org["Id"], "managementAccount": org["MasterAccountId"], "isManagement": org["MasterAccountId"] == ACCOUNT, "delegated": []}
    if not res["isManagement"]:
        try:   # works only when this account is a delegated administrator of at least one service
            res["delegated"] = sorted(x["ServicePrincipal"] for page in o.get_paginator("list_delegated_services_for_account").paginate(AccountId=ACCOUNT)
                                      for x in page["DelegatedServices"])
        except ClientError as e:
            if e.response["Error"]["Code"] not in ("AccessDeniedException", "AccountNotRegisteredException"):
                raise
    missing = [sp for sp in REQUIRED_DELEGATIONS if sp not in res["delegated"]]
    res["deployment"] = "management" if res["isManagement"] else ("delegated" if not missing else "")
    res["missingDelegations"] = [] if res["isManagement"] else missing
    res["bootstrapCommand"] = "" if res["isManagement"] else f"deploy/org-bootstrap.sh {ACCOUNT}   # 在组织管理账号 {org['MasterAccountId']} 中运行"
    return res


# a dedicated security account needs these delegations from the management account (deploy/org-bootstrap.sh)
REQUIRED_DELEGATIONS = ("securityhub.amazonaws.com", "member.org.stacksets.cloudformation.amazonaws.com")
OPTIONAL_DELEGATIONS = ("access-analyzer.amazonaws.com", "cloudtrail.amazonaws.com")   # only needed when SecLoop must create them


def org_status():
    s, out = _stack()
    cfg = _deployed_config(out)
    org = _org()
    res = {"inOrganization": bool(org), "enabled": bool((cfg.get("organization") or {}).get("enabled")), "stackStatus": s["StackStatus"],
           "mode": (cfg.get("organization") or {}).get("mode", "monitor"),
           "lastTask": _task_read()}
    if not org:
        return res
    res.update(org)
    o_cfg = cfg.get("organization") or {}
    res["scope"] = o_cfg.get("scope", "all")
    res["selected"] = o_cfg.get("accounts") or []
    res["self"] = ACCOUNT
    if not org["deployment"]:
        return res
    o = client("organizations")
    accts = [a for page in o.get_paginator("list_accounts").paginate() for a in page["Accounts"]]
    res["accounts"] = [{"id": a["Id"], "name": a.get("Name", ""), "status": a["Status"], "management": a["Id"] == org["managementAccount"],
                        "self": a["Id"] == ACCOUNT} for a in accts]
    sh = client("securityhub")
    try:
        if org["deployment"] == "delegated":   # ListOrganizationAdminAccounts is management-account only; the delegation proves it
            res["securityHubAdmin"] = ACCOUNT if "securityhub.amazonaws.com" in org["delegated"] else ""
        else:
            admins = sh.list_organization_admin_accounts().get("AdminAccounts", [])
            res["securityHubAdmin"] = next((a["AccountId"] for a in admins if a.get("Status") == "ENABLED"), "")
        res["securityHubMembers"] = len([m for page in sh.get_paginator("list_members").paginate(OnlyAssociated=False) for m in page["Members"]])
    except ClientError as e:
        res["securityHubError"] = str(e)[:200]
    try:
        inst = [x for page in client("cloudformation").get_paginator("list_stack_instances").paginate(
                    StackSetName="secloop-org-member", CallAs="DELEGATED_ADMIN" if org["deployment"] == "delegated" else "SELF")
                for x in page["Summaries"]]
        by = {}
        for x in inst:
            k = x.get("StackInstanceStatus", {}).get("DetailedStatus") or x.get("Status")
            by[k] = by.get(k, 0) + 1
        res["stackSet"] = {"instances": len(inst), "byStatus": by,
                           "failed": [{"account": x["Account"], "reason": x.get("StatusReason", "")[:200]} for x in inst
                                      if (x.get("StackInstanceStatus", {}).get("DetailedStatus") or "") in ("FAILED", "INOPERABLE")][:20]}
    except ClientError:
        res["stackSet"] = None
    return res


MODES = ("monitor", "remediate")   # 仅监测 / 监测与处置


def _wait_sh_admin(sh, attempts=12, delay=5):
    """Delegated admin activation is asynchronous: poll until Security Hub reports this account ENABLED (at most ~60 s)."""
    for _ in range(attempts):
        if any(a["AccountId"] == ACCOUNT and a.get("Status") == "ENABLED"
               for a in sh.list_organization_admin_accounts().get("AdminAccounts", [])):
            return
        time.sleep(delay)   # back-off between readiness polls (bounded by attempts)
    raise RuntimeError("Security Hub 委派管理员未在 60 秒内生效，请稍后重试")


def _wait_gd_admin(gd, attempts=12, delay=5):
    """Same as _wait_sh_admin for GuardDuty (at most ~60 s)."""
    for _ in range(attempts):
        if any(a["AdminAccountId"] == ACCOUNT and a.get("AdminStatus") == "ENABLED"
               for a in gd.list_organization_admin_accounts().get("AdminAccounts", [])):
            return
        time.sleep(delay)   # back-off between readiness polls (bounded by attempts)
    raise RuntimeError("GuardDuty 委派管理员未在 60 秒内生效，请稍后重试")


def _org_accounts_all():
    return [a for page in client("organizations").get_paginator("list_accounts").paginate() for a in page["Accounts"]]


GONE = ("Removed", "Resigned", "Deleted")   # member statuses that no longer aggregate findings to this account


def _guardduty_members(cfg, scope, want, all_accts, delegated, org):
    """GuardDuty findings of managed accounts reach this account when it is the GuardDuty administrator: add the in-scope
    accounts as members (GuardDuty is then enabled in them); scope "all" also auto-enables new accounts. Skipped when the
    GuardDuty source is off or this account is not the GuardDuty administrator."""
    if not (cfg.get("ingestion") or {}).get("sources", {}).get("gd"):
        return []
    gd = client("guardduty")
    note = "成员账号不会自动开启 GuardDuty（已开启的账号，其发现仍经 Security Hub 汇聚）"
    out = []
    if delegated:
        if "guardduty.amazonaws.com" not in org["delegated"]:
            return [f"GuardDuty：本账号不是 GuardDuty 委派管理员，{note}；在管理账号运行 org-bootstrap.sh"]
    else:   # management-account deployment: make this account the GuardDuty administrator, as for Security Hub
        admins = [a["AdminAccountId"] for a in gd.list_organization_admin_accounts().get("AdminAccounts", []) if a.get("AdminStatus") == "ENABLED"]
        if admins and ACCOUNT not in admins:
            return [f"GuardDuty：委派管理员已是账号 {admins[0]}（未改动），{note}"]
        if not admins:
            gd.enable_organization_admin_account(AdminAccountId=ACCOUNT); out.append("已把本账号设为 GuardDuty 委派管理员")
            _wait_gd_admin(gd)
    det = (gd.list_detectors().get("DetectorIds") or [None])[0]
    if not det:
        return out + ["GuardDuty：本账号还没有 detector（部署主栈时会开启），稍后重新开启组织管理以加入成员"]
    if scope == "all":
        gd.update_organization_configuration(DetectorId=det, AutoEnableOrganizationMembers="NEW"); out.append("GuardDuty：新账号自动开启")
    have = {m["AccountId"] for page in gd.get_paginator("list_members").paginate(DetectorId=det, OnlyAssociated="false") for m in page["Members"]
            if m.get("RelationshipStatus") not in GONE}   # a removed / resigned member must be added again
    email = {a["Id"]: a.get("Email", "") for a in all_accts}
    new = [a for a in want if a not in have and a != org["managementAccount"]]   # the management account manages its own detector
    for i in range(0, len(new), 50):
        gd.create_members(DetectorId=det, AccountDetails=[{"AccountId": a, "Email": email.get(a) or f"{a}@example.invalid"} for a in new[i:i + 50]])
    if new:
        out.append(f"GuardDuty：已把 {len(new)} 个账号加入（成员账号随之开启 GuardDuty 默认功能）")
    return out


def _org_resource_flags(cur, deployment, org_trail, analyzer_types):
    """Which organization-level resources the stack creates. While organization mode stays on, resources SecLoop created stay
    owned by the stack: an organization trail / analyzer that exists now may be our own, and recomputing "create only when
    none exists" would delete it on a scope or mode change. Configs written before the "deployment" field existed come from
    management-account deployments."""
    keep = bool(cur.get("enabled")) and cur.get("deployment", "management") == deployment
    own = lambda k: keep and bool(cur.get(k))   # noqa: E731
    create_trail = own("createOrgTrail") or not org_trail
    return {"createExternalAnalyzer": own("createExternalAnalyzer") or "ORGANIZATION" not in analyzer_types,
            "createOrgTrail": create_trail,
            **({k: cur.get(k, False) for k in ("orgTrailBucketExists", "orgTrailBucketPolicyExists")} if own("createOrgTrail")
               else _trail_bucket_state(create_trail)),
            "createUnusedAnalyzer": own("createUnusedAnalyzer") or "ORGANIZATION_UNUSED_ACCESS" not in analyzer_types}


def _trail_bucket_state(create):
    """The organization trail bucket and its policy are retained when organization mode is turned off (audit logs);
    turning it on again must reuse them instead of creating them."""
    if not create:
        return {"orgTrailBucketExists": False, "orgTrailBucketPolicyExists": False}
    s3, name = client("s3"), f"secloop-org-trail-{ACCOUNT}-{REGION}"
    try:
        s3.head_bucket(Bucket=name, ExpectedBucketOwner=ACCOUNT)
    except ClientError as e:
        if e.response["Error"]["Code"] in ("404", "NoSuchBucket", "NotFound"):
            return {"orgTrailBucketExists": False, "orgTrailBucketPolicyExists": False}
        raise
    try:
        s3.get_bucket_policy(Bucket=name, ExpectedBucketOwner=ACCOUNT)
        has_policy = True
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
        has_policy = False
    return {"orgTrailBucketExists": True, "orgTrailBucketPolicyExists": has_policy}


def _remove_members(cur):
    """Remove the Security Hub / GuardDuty member relationships of the managed accounts (scope "all": every member) and turn
    auto-enable off. The services stay enabled in those accounts (and keep billing there) until their owners disable them."""
    steps, scope = [], cur.get("scope", "all")
    picked = {str(a) for a in cur.get("accounts") or []}
    sh = client("securityhub")
    try:
        if scope == "all":
            sh.update_organization_configuration(AutoEnable=False, AutoEnableStandards="NONE")
        ids = [m["AccountId"] for page in sh.get_paginator("list_members").paginate(OnlyAssociated=False) for m in page["Members"]
               if scope == "all" or m["AccountId"] in picked]
        for i in range(0, len(ids), 50):
            sh.disassociate_members(AccountIds=ids[i:i + 50]); sh.delete_members(AccountIds=ids[i:i + 50])
        steps.append(f"Security Hub：已移除 {len(ids)} 个成员" + ("，新账号不再自动开启" if scope == "all" else ""))
    except ClientError as e:
        steps.append(f"Security Hub 成员移除失败：{e.response['Error']['Code']}")
    gd = client("guardduty")
    try:
        det = (gd.list_detectors().get("DetectorIds") or [None])[0]
        if det:
            if scope == "all":
                gd.update_organization_configuration(DetectorId=det, AutoEnableOrganizationMembers="NONE")
            ids = [m["AccountId"] for page in gd.get_paginator("list_members").paginate(DetectorId=det, OnlyAssociated="false")
                   for m in page["Members"] if scope == "all" or m["AccountId"] in picked]
            for i in range(0, len(ids), 50):
                gd.disassociate_members(DetectorId=det, AccountIds=ids[i:i + 50]); gd.delete_members(DetectorId=det, AccountIds=ids[i:i + 50])
            steps.append(f"GuardDuty：已移除 {len(ids)} 个成员" + ("，新账号不再自动开启" if scope == "all" else ""))
    except ClientError as e:
        steps.append(f"GuardDuty 成员移除失败：{e.response['Error']['Code']}")
    return steps


def exposure_snapshot(viewer=None):
    """Latest public exposure scan (written by secloop-exposure-scanner); account-scoped viewers get only their accounts."""
    try:
        body = client("s3").get_object(Bucket=os.environ["ARTIFACTS_BUCKET"], Key="exposure/latest.json", ExpectedBucketOwner=ACCOUNT)["Body"].read()
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return {"generated": None, "groups": [], "accounts": [], "failed": {}}
        raise
    snap = json.loads(body)
    if viewer:
        keep = set(viewer)
        snap["groups"] = [g for g in snap.get("groups", []) if g.get("account") in keep]
        snap["accounts"] = [a for a in snap.get("accounts", []) if a in keep]
        snap["failed"] = {k: v for k, v in (snap.get("failed") or {}).items() if k in keep}
    return snap


def org_standards(enable=None, caller=""):
    """Start the Security Hub standards check (and FSBP enablement) of the managed accounts in secloop-org-standards, without
    waiting: it can take longer than the API's 30 s. The console polls GET /api/org/standards for a result newer than "requested"."""
    requested = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        client("lambda").invoke(FunctionName="secloop-org-standards", InvocationType="Event",
                                Payload=json.dumps({"enable": enable or [], "caller": caller, "requested": requested}).encode())
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceNotFoundException":   # the function exists only while organization mode is on
            return 400, {"error": "组织管理未开启"}
        raise
    return 202, {"state": "started", "requested": requested}


def org_standards_result():
    """Latest result written by secloop-org-standards (generated / requested timestamps, accounts or error)."""
    try:
        body = client("s3").get_object(Bucket=os.environ["ARTIFACTS_BUCKET"], Key="org/standards.json", ExpectedBucketOwner=ACCOUNT)["Body"].read()
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return {"generated": None, "accounts": []}
        raise
    return json.loads(body)


def org_set(enable, caller, mode=None, scope=None, accounts=None, remove_members=False):
    """Enable / disable organization mode, or change its mode / scope.
    deployment "management": SecLoop runs in the management account and does the one-time organization setup itself.
    deployment "delegated" (recommended): SecLoop runs in a dedicated security account; the management account has already run
    deploy/org-bootstrap.sh (trusted access + delegated administrator registrations), so only delegated-admin calls are made here.
    Disabling removes the StackSet (member resources) via the stack; Security Hub / GuardDuty stay enabled in the member accounts.
    remove_members also removes their member relationships with this account (findings stop arriving here) and turns auto-enable off."""
    org = _org()
    if not org:
        return 400, {"error": "本账号不在 AWS Organizations 组织中"}
    s, out = _stack()
    if s["StackStatus"].endswith("_IN_PROGRESS"):
        return 409, {"error": f"栈正在更新（{s['StackStatus']}），请稍后再试"}
    cfg = _deployed_config(out)
    cur = cfg.get("organization") or {}
    steps = []
    if not enable:
        if remove_members:
            steps += _remove_members(cur)
        new_org = dict(cur, enabled=False)
        code, res = apply(cfg, caller, org=new_org)
        audit("config_change", {"changed_by": caller["user"], "organization": "disabled", "removed_members": bool(remove_members)})
        return code, dict(res, steps=steps)
    if not org["deployment"]:
        return 400, {"error": "本账号既不是组织管理账号，也还没有被注册为委派管理员。请在组织管理账号运行：" + org["bootstrapCommand"],
                     "missingDelegations": org["missingDelegations"]}
    delegated = org["deployment"] == "delegated"
    scope = scope if scope in ("all", "selected") else cur.get("scope", "all")
    all_accts = _org_accounts_all()
    active = {a["Id"] for a in all_accts if a["Status"] == "ACTIVE"}
    if scope == "selected":
        accounts = sorted({str(a) for a in (accounts if accounts is not None else cur.get("accounts") or [])} - {ACCOUNT})   # this account is always managed
        bad = [a for a in accounts if a not in active]
        if bad:
            return 400, {"error": "以下账号不是组织中的有效账号：" + ", ".join(bad)}
        if not accounts:
            return 400, {"error": "请至少选择一个要管理的账号（本账号始终纳入管理）"}
    else:
        accounts = []
    o, sh, cf = client("organizations"), client("securityhub"), client("cloudformation")
    if delegated:
        if cf.describe_organizations_access(CallAs="DELEGATED_ADMIN").get("Status") != "ENABLED":
            return 400, {"error": "组织未开启 CloudFormation StackSets 可信访问。请在组织管理账号运行：" + org["bootstrapCommand"]}
    else:
        if cf.describe_organizations_access().get("Status") != "ENABLED":
            cf.activate_organizations_access(); steps.append("已开启 CloudFormation StackSets 的组织可信访问")
        enabled = {x["ServicePrincipal"] for page in o.get_paginator("list_aws_service_access_for_organization").paginate()
                   for x in page["EnabledServicePrincipals"]}
        gd_on = bool((cfg.get("ingestion") or {}).get("sources", {}).get("gd"))
        for sp in ("access-analyzer.amazonaws.com", "securityhub.amazonaws.com", "cloudtrail.amazonaws.com") + (("guardduty.amazonaws.com",) if gd_on else ()):
            if sp not in enabled:
                o.enable_aws_service_access(ServicePrincipal=sp); steps.append(f"已开启 {sp} 的组织可信访问")
    admins = sh.list_organization_admin_accounts().get("AdminAccounts", []) if not delegated else []
    cur_admin = next((a["AccountId"] for a in admins if a.get("Status") == "ENABLED"), "")
    if not delegated:
        if cur_admin and cur_admin != ACCOUNT:
            return 400, {"error": f"Security Hub 委派管理员已是账号 {cur_admin}，请在该账号部署 SecLoop（推荐的独立安全账号方式），或先取消该委派"}
        if not cur_admin:
            sh.enable_organization_admin_account(AdminAccountId=ACCOUNT); steps.append("已把本账号设为 Security Hub 委派管理员")
            _wait_sh_admin(sh)
    if scope == "all":
        sh.update_organization_configuration(AutoEnable=True, AutoEnableStandards="DEFAULT"); steps.append("新账号自动开启 Security Hub")
        want = sorted(active - {ACCOUNT})
    else:
        want = list(accounts)   # existing Security Hub settings for other accounts are left as they are
    have = {m["AccountId"] for page in sh.get_paginator("list_members").paginate(OnlyAssociated=False) for m in page["Members"]
            if m.get("MemberStatus") not in GONE}   # e.g. "Removed" after the administrator changed: add it again
    new = [a for a in want if a not in have]
    for i in range(0, len(new), 50):
        sh.create_members(AccountDetails=[{"AccountId": a} for a in new[i:i + 50]])
    if new:
        steps.append(f"已把 {len(new)} 个账号加入 Security Hub")
    steps += _guardduty_members(cfg, scope, want, all_accts, delegated, org)
    aa = client("accessanalyzer")
    types = {x["type"] for page in aa.get_paginator("list_analyzers").paginate() for x in page["analyzers"]}
    org_trail = any(t.get("IsOrganizationTrail") for t in client("cloudtrail").describe_trails(includeShadowTrails=True)["trailList"])
    need = {"access-analyzer.amazonaws.com": not ({"ORGANIZATION", "ORGANIZATION_UNUSED_ACCESS"} <= types),
            "cloudtrail.amazonaws.com": not org_trail}
    if delegated:
        lacking = [sp for sp, n in need.items() if n and sp not in org["delegated"]]
        if lacking:
            return 400, {"error": "需要在组织管理账号把本账号注册为以下服务的委派管理员（或预先在组织中创建对应的组织分析器 / 组织 trail）："
                                  + ", ".join(lacking) + "。运行：" + org["bootstrapCommand"]}
    root = o.list_roots()["Roots"][0]["Id"]
    new_org = {"enabled": True, "orgId": org["orgId"], "rootId": root, "managementAccount": org["managementAccount"],
               "deployment": org["deployment"], "scope": scope, "accounts": accounts,
               "mode": mode if mode in MODES else cur.get("mode", "monitor"),
               **_org_resource_flags(cur, org["deployment"], org_trail, types)}
    code, res = apply(cfg, caller, org=new_org)
    audit("config_change", {"changed_by": caller["user"], "organization": "enabled", "deployment": org["deployment"], "mode": new_org["mode"],
                            "scope": scope, "accounts": accounts, "steps": steps})
    return code, dict(res, steps=steps)


TASK_KEY = "templates/org-task.json"   # result of the last enable / disable (shown on the 组织管理 page)


def _task_record(rec):
    bucket = _stack()[1]["CodeS3Bucket"]
    client("s3").put_object(Bucket=bucket, Key=TASK_KEY, Body=json.dumps(rec, ensure_ascii=False, default=str).encode(), ContentType="application/json")


def _task_read():
    try:
        bucket = _stack()[1]["CodeS3Bucket"]
        return json.loads(client("s3").get_object(Bucket=bucket, Key=TASK_KEY)["Body"].read())
    except ClientError:
        return None


def run_org_task(event):
    """Asynchronous part of POST /api/org: the organization setup and the stack update can take longer than the API's 30 s."""
    enable, caller, mode = bool(event["enable"]), event["caller"], event.get("mode")
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        code, res = org_set(enable, caller, mode, event.get("scope"), event.get("accounts"), bool(event.get("removeMembers")))
        _task_record({"enable": enable, "mode": mode, "scope": event.get("scope"), "started": started, "code": code, **res})
    except Exception as e:  # noqa: BLE001
        log.exception("org task failed")
        _task_record({"enable": enable, "started": started, "code": 500, "error": str(e)[:500]})


def handler(event, ctx):
    if event.get("_task") == "org_set":     # self-invoked asynchronously by POST /api/org
        return run_org_task(event)
    caller = _caller(event)
    method = (event.get("requestContext") or {}).get("http", {}).get("method", "GET")
    path = event.get("rawPath", "")
    if not VIEW_GROUPS & set(caller["groups"]) and not caller["accounts"]:
        return _resp(403, {"error": "当前用户不在 SecLoopAdmin / SecLoopViewer / SecLoopAccount-<账号 ID> 组"})
    if caller["accounts"] and path not in ("/api/status", "/api/dashboard", "/api/exposure"):   # account-scoped viewers: dashboards only
        return _resp(403, {"error": "按账号限定的只读用户只能查看看板"})
    try:
        if method == "GET" and path == "/api/status":
            s, out = _stack()
            return _resp(200, {"mode": "cloud", "stack": STACK, "stackStatus": s["StackStatus"], "region": REGION, "account": ACCOUNT,
                               "caller": caller["user"], "groups": caller["groups"], "canUpdate": ADMIN_GROUP in caller["groups"],
                               "scopedAccounts": caller["accounts"], "auditUri": "" if caller["accounts"] else out.get("AuditLogS3Uri", "")})
        if method == "GET" and path == "/api/config":
            return _resp(200, _deployed_config(_stack()[1]))
        if method == "GET" and path == "/api/dashboard":
            return _resp(200, dashboard(caller["accounts"]))
        if method == "GET" and path == "/api/exposure":
            return _resp(200, exposure_snapshot(caller["accounts"]))
        if method == "POST" and path == "/api/exposure/scan":
            if ADMIN_GROUP not in caller["groups"]:
                return _resp(403, {"error": "只有 SecLoopAdmin 可以发起扫描"})
            client("lambda").invoke(FunctionName="secloop-exposure-scanner", InvocationType="Event", Payload=json.dumps({"manual": True}).encode())
            audit("config_change", {"changed_by": caller["user"], "action": "exposure_scan"})
            return _resp(202, {"state": "started"})
        if method == "GET" and path == "/api/cost":
            return _resp(200, month_cost_cached())
        if method == "POST" and path == "/api/cost/refresh":
            if ADMIN_GROUP not in caller["groups"]:
                return _resp(403, {"error": "只有 SecLoopAdmin 可以刷新费用"})
            return _resp(200, month_cost_cached(force=True))
        if method == "GET" and path == "/api/org":
            return _resp(200, org_status())
        if method == "GET" and path == "/api/org/standards":
            return _resp(200, org_standards_result())
        if method == "POST" and path == "/api/org/standards/check":
            return _resp(*org_standards(None, caller["user"]))
        if method == "POST" and path == "/api/org/standards":
            if ADMIN_GROUP not in caller["groups"]:
                return _resp(403, {"error": "只有 SecLoopAdmin 组成员可以开启安全标准"})
            raw = event.get("body") or "{}"
            accts = (json.loads(base64.b64decode(raw) if event.get("isBase64Encoded") else raw) or {}).get("accounts")
            if not isinstance(accts, list) or not accts or len(accts) > 5000 or not all(isinstance(a, str) and a.isdigit() and len(a) == 12 for a in accts):
                return _resp(400, {"error": "accounts 必须是 12 位账号 ID 列表"})
            code, res = org_standards(accts, caller["user"])
            audit("config_change", {"changed_by": caller["user"], "enable_standard": "FSBP", "accounts": accts})
            return _resp(code, res)
        if method == "POST" and path == "/api/org":
            if ADMIN_GROUP not in caller["groups"]:
                return _resp(403, {"error": "只有 SecLoopAdmin 组成员可以开启 / 关闭组织管理"})
            raw = event.get("body") or "{}"
            body = json.loads(base64.b64decode(raw) if event.get("isBase64Encoded") else raw)
            org = _org()
            if body.get("enable") and (not org or not org["deployment"]):
                return _resp(400, {"error": "只有组织管理账号，或已由管理账号注册为委派管理员的安全账号，可以开启组织管理"
                                            + ("。请在组织管理账号运行：" + org["bootstrapCommand"] if org else ""),
                                   "missingDelegations": (org or {}).get("missingDelegations", [])})
            accounts = body.get("accounts")
            if accounts is not None and (not isinstance(accounts, list) or len(accounts) > 5000
                                         or not all(isinstance(a, str) and a.isdigit() and len(a) == 12 for a in accounts)):
                return _resp(400, {"error": "accounts 必须是 12 位账号 ID 列表"})
            if _stack()[0]["StackStatus"].endswith("_IN_PROGRESS"):
                return _resp(409, {"error": "栈正在更新，请稍后再试"})
            _task_record({"enable": bool(body.get("enable")), "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "state": "starting"})
            client("lambda").invoke(FunctionName=ctx.function_name, InvocationType="Event",
                                    Payload=json.dumps({"_task": "org_set", "enable": bool(body.get("enable")), "mode": body.get("mode"),
                                                        "scope": body.get("scope"), "accounts": accounts, "caller": caller,
                                                        "removeMembers": bool(body.get("removeMembers"))}).encode())
            return _resp(202, {"state": "starting"})
        if method == "GET" and path == "/api/apply/status":
            return _resp(200, apply_status())
        if method == "POST" and path == "/api/apply":
            if ADMIN_GROUP not in caller["groups"]:
                return _resp(403, {"error": "只有 SecLoopAdmin 组成员可以更新栈"})
            raw = event.get("body") or "{}"
            body = json.loads(base64.b64decode(raw) if event.get("isBase64Encoded") else raw)
            code, res = apply(body.get("config") or {}, caller)
            return _resp(code, res)
        return _resp(404, {"error": "not found"})
    except ValueError as e:
        return _resp(400, {"error": str(e)})
    except Exception as e:  # noqa: BLE001
        log.exception("console api error")
        return _resp(500, {"error": str(e)[:300]})
