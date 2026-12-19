# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Console API (behind API Gateway HTTP API + Cognito JWT authorizer).

Routes (all require a valid Cognito access token, checked by API Gateway before this code runs):
  GET  /api/status        stack status, caller, whether the caller may update
  GET  /api/config        config.json currently deployed (AppConfig)
  GET  /api/dashboard     read-only dashboard data
  POST /api/apply         {"config": {...}}  -> regenerate the template and update the main stack   (group SecLoopAdmin)
  GET  /api/apply/status  stack status + recent events

The update runs as a dedicated CloudFormation service role (CFN_ROLE_ARN); this function can only pass that role to
CloudFormation and write templates under templates/ in the artifact bucket.
"""
import base64
import json
import os
import contextlib
import io
import runpy
import sys
import tempfile
import time

from botocore.exceptions import ClientError

from .common import ACCOUNT, REGION, audit, client, log, org_accounts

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
    return {"user": claims.get("username") or claims.get("sub", ""), "groups": sorted(groups)}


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
        rule = ("cspm:" + cid.replace(".", "_")) if cid.startswith("IAM.") else ("ct:" + pf["secloop/rule"]) if pf.get("secloop/rule") else source
    return {"source": source, "rule": rule, "label": udf.get("secloop_label") or SEV_TO_LABEL.get((f.get("Severity") or {}).get("Label"), "LOW"),
            "triaged": bool(udf.get("secloop_incident") or udf.get("secloop_label")), "workflow": (f.get("Workflow") or {}).get("Status", ""),
            "account": f.get("AwsAccountId", "")}


def dashboard():
    errors, findings, incidents, execs = [], [], [], []
    eq = lambda v: [{"Comparison": "EQUALS", "Value": v}]  # noqa: E731
    base = {"RecordState": eq("ACTIVE"), "WorkflowStatus": eq("NEW") + eq("NOTIFIED")}
    queries = {"secloop": {"GeneratorId": [{"Comparison": "PREFIX", "Value": "secloop/"}]},   # every account (organization mode included)
               "access_analyzer": {"ProductName": eq("IAM Access Analyzer")},
               "iam_controls": {"ComplianceSecurityControlId": [{"Comparison": "PREFIX", "Value": "IAM."}], "ComplianceStatus": eq("FAILED")}}
    for src, flt in queries.items():
        try:
            findings += [_row(f, src) for f in _findings(dict(flt, **base))]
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
        arn = f"arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:secloop-pipeline"
        execs = [{"name": x["name"], "status": x["status"], "start": x.get("startDate"), "stop": x.get("stopDate")}
                 for x in client("stepfunctions").list_executions(stateMachineArn=arn, maxResults=200)["executions"]]
    except Exception as e:  # noqa: BLE001
        errors.append(f"Step Functions: {str(e)[:200]}")
    return {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "account": ACCOUNT, "region": REGION, "stack": STACK,
            "findings": findings, "incidents": incidents, "executions": execs, "errors": errors}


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
    return {"orgId": org["Id"], "managementAccount": org["MasterAccountId"], "isManagement": org["MasterAccountId"] == ACCOUNT}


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
    if not org["isManagement"]:
        return res
    o = client("organizations")
    accts = [a for page in o.get_paginator("list_accounts").paginate() for a in page["Accounts"]]
    res["accounts"] = [{"id": a["Id"], "name": a.get("Name", ""), "status": a["Status"], "management": a["Id"] == ACCOUNT} for a in accts]
    sh = client("securityhub")
    try:
        admins = sh.list_organization_admin_accounts().get("AdminAccounts", [])
        res["securityHubAdmin"] = next((a["AccountId"] for a in admins if a.get("Status") == "ENABLED"), "")
        res["securityHubMembers"] = len([m for page in sh.get_paginator("list_members").paginate(OnlyAssociated=False) for m in page["Members"]])
    except ClientError as e:
        res["securityHubError"] = str(e)[:200]
    try:
        inst = [x for page in client("cloudformation").get_paginator("list_stack_instances").paginate(StackSetName="secloop-org-member")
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


def org_set(enable, caller, mode=None):
    """Enable / disable organization mode (management account only). Enabling first does the one-time organization setup
    that CloudFormation cannot express, then updates the stack; disabling removes the StackSet (member resources) via the stack."""
    org = _org()
    if not org or not org["isManagement"]:
        return 400, {"error": "只有在组织管理账号中部署的控制台可以开启组织管理"}
    s, out = _stack()
    if s["StackStatus"].endswith("_IN_PROGRESS"):
        return 409, {"error": f"栈正在更新（{s['StackStatus']}），请稍后再试"}
    cfg = _deployed_config(out)
    steps = []
    if enable:
        o, sh, cf = client("organizations"), client("securityhub"), client("cloudformation")
        if cf.describe_organizations_access().get("Status") != "ENABLED":
            cf.activate_organizations_access(); steps.append("已开启 CloudFormation StackSets 的组织可信访问")
        enabled = {x["ServicePrincipal"] for page in o.get_paginator("list_aws_service_access_for_organization").paginate()
                   for x in page["EnabledServicePrincipals"]}
        for sp in ("access-analyzer.amazonaws.com", "securityhub.amazonaws.com", "cloudtrail.amazonaws.com"):
            if sp not in enabled:
                o.enable_aws_service_access(ServicePrincipal=sp); steps.append(f"已开启 {sp} 的组织可信访问")
        admins = sh.list_organization_admin_accounts().get("AdminAccounts", [])
        cur = next((a["AccountId"] for a in admins if a.get("Status") == "ENABLED"), "")
        if cur and cur != ACCOUNT:
            return 400, {"error": f"Security Hub 委派管理员已是账号 {cur}，请在该账号部署安全管理员版本，或先取消该委派"}
        if not cur:
            sh.enable_organization_admin_account(AdminAccountId=ACCOUNT); steps.append("已把本账号设为 Security Hub 委派管理员")
            _wait_sh_admin(sh)
        sh.update_organization_configuration(AutoEnable=True, AutoEnableStandards="DEFAULT"); steps.append("新账号自动开启 Security Hub")
        accts = org_accounts()[1:]   # active accounts except this one
        have = {m["AccountId"] for page in sh.get_paginator("list_members").paginate(OnlyAssociated=False) for m in page["Members"]}
        new = [a for a in accts if a not in have]
        for i in range(0, len(new), 50):
            sh.create_members(AccountDetails=[{"AccountId": a} for a in new[i:i + 50]])
        if new:
            steps.append(f"已把 {len(new)} 个现有账号加入 Security Hub")
        aa = client("accessanalyzer")
        types = {x["type"] for page in aa.get_paginator("list_analyzers").paginate() for x in page["analyzers"]}
        root = o.list_roots()["Roots"][0]["Id"]
        org_trail = any(t.get("IsOrganizationTrail") for t in client("cloudtrail").describe_trails(includeShadowTrails=True)["trailList"])
        cur = cfg.get("organization") or {}
        new_org = {"enabled": True, "orgId": org["orgId"], "rootId": root,
                   "mode": mode if mode in MODES else cur.get("mode", "monitor"),
                   "createExternalAnalyzer": "ORGANIZATION" not in types,
                   "createOrgTrail": not org_trail,
                   "createUnusedAnalyzer": "ORGANIZATION_UNUSED_ACCESS" not in types}
    else:
        new_org = dict(cfg.get("organization") or {}, enabled=False)
    code, res = apply(cfg, caller, org=new_org)
    audit("config_change", {"changed_by": caller["user"], "organization": "enabled" if enable else "disabled", "mode": new_org.get("mode"), "steps": steps})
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
        code, res = org_set(enable, caller, mode)
        _task_record({"enable": enable, "mode": mode, "started": started, "code": code, **res})
    except Exception as e:  # noqa: BLE001
        log.exception("org task failed")
        _task_record({"enable": enable, "started": started, "code": 500, "error": str(e)[:500]})


def handler(event, ctx):
    if event.get("_task") == "org_set":     # self-invoked asynchronously by POST /api/org
        return run_org_task(event)
    caller = _caller(event)
    method = (event.get("requestContext") or {}).get("http", {}).get("method", "GET")
    path = event.get("rawPath", "")
    if not VIEW_GROUPS & set(caller["groups"]):
        return _resp(403, {"error": "当前用户不在 SecLoopAdmin / SecLoopViewer 组"})
    try:
        if method == "GET" and path == "/api/status":
            s, out = _stack()
            return _resp(200, {"mode": "cloud", "stack": STACK, "stackStatus": s["StackStatus"], "region": REGION, "account": ACCOUNT,
                               "caller": caller["user"], "groups": caller["groups"], "canUpdate": ADMIN_GROUP in caller["groups"],
                               "auditUri": out.get("AuditLogS3Uri", "")})
        if method == "GET" and path == "/api/config":
            return _resp(200, _deployed_config(_stack()[1]))
        if method == "GET" and path == "/api/dashboard":
            return _resp(200, dashboard())
        if method == "GET" and path == "/api/org":
            return _resp(200, org_status())
        if method == "POST" and path == "/api/org":
            if ADMIN_GROUP not in caller["groups"]:
                return _resp(403, {"error": "只有 SecLoopAdmin 组成员可以开启 / 关闭组织管理"})
            raw = event.get("body") or "{}"
            body = json.loads(base64.b64decode(raw) if event.get("isBase64Encoded") else raw)
            org = _org()
            if not org or not org["isManagement"]:
                return _resp(400, {"error": "只有在组织管理账号中部署的控制台可以开启组织管理"})
            if _stack()[0]["StackStatus"].endswith("_IN_PROGRESS"):
                return _resp(409, {"error": "栈正在更新，请稍后再试"})
            _task_record({"enable": bool(body.get("enable")), "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "state": "starting"})
            client("lambda").invoke(FunctionName=ctx.function_name, InvocationType="Event",
                                    Payload=json.dumps({"_task": "org_set", "enable": bool(body.get("enable")), "mode": body.get("mode"),
                                                        "caller": caller}).encode())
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
