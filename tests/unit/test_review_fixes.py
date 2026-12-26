# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Regression tests for the code-review findings (incident keys, viewer scope, organization resources, GuardDuty archive,
related findings, exposure chunks, asynchronous standards check, severity bands, parallel exposure scan)."""
import importlib.util
import io
import json
import os
import threading
import time
import types

from stub import check, done

os.environ.update(ACCOUNT_ID="111111111111", STACK_NAME="secloop", INCIDENTS_TABLE="t", ARTIFACTS_BUCKET="artifacts")
import botocore.exceptions as bex  # noqa: E402  (stub)
from secloop import collect, common, console_api, exposure, pipeline, severity  # noqa: E402

A = "111111111111"
GD = {"Id": "arn:aws:guardduty:us-east-1:222222222222:detector/d1/finding/f1", "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
      "GeneratorId": "arn:aws:guardduty:us-east-1:222222222222:detector/d1", "AwsAccountId": "222222222222", "ProductName": "GuardDuty",
      "Types": ["TTPs/Initial Access/UnauthorizedAccess:IAMUser-ConsoleLoginSuccess.B"], "Severity": {"Product": 5.0},
      "Resources": [{"Type": "AwsIamAccessKey", "Id": "AWS::IAM::AccessKey:ASIAXXX",
                     "Details": {"AwsIamAccessKey": {"PrincipalType": "IAMUser", "PrincipalName": "alice"}}}]}


class Tbl:
    def __init__(s, items=None): s.items, s.updates = dict(items or {}), []
    def get_item(s, Key): return {"Item": s.items.get(Key["incident_key"])} if Key["incident_key"] in s.items else {}
    def update_item(s, **k): s.updates.append(k)


# 1 loop_failure marks the incident under the same key as triage (GuardDuty: type + principal, not GeneratorId + resource)
tbl = Tbl()
pipeline.incidents = lambda: tbl
pipeline.audit = lambda *a, **k: None
pipeline._publish = lambda *a, **k: None
pipeline.loop_failure({"finding": GD, "error": {"Error": "X"}}, None)
key = tbl.updates[0]["Key"]["incident_key"]
check("1 loop_failure uses incident_key_of (GuardDuty)", key == common.incident_key_of(GD), key)
check("1 GuardDuty key differs from the generator-based key", key != common.sha256(GD["GeneratorId"], GD["Resources"][0]["Id"], "222222222222"))

# 2 + 8 dashboard scope: the pipeline's in_scope, narrowed to the viewer, failing closed
console_api._stack = lambda: ({}, {})
def scope_for(org, viewer, fail=False):
    def dep(_):
        if fail: raise RuntimeError("AppConfig throttled")
        return {"organization": org}
    console_api._deployed_config = dep
    errors = []
    allowed, scope = console_api._dashboard_scope(viewer, errors)
    return allowed, scope, errors
allowed, scope, errs = scope_for({}, ["222222222222"], fail=True)
check("2 config failure + viewer: only the viewer's account", allowed("222222222222") and not allowed("333333333333") and scope == ["222222222222"] and errs, (scope, errs))
allowed, scope, _ = scope_for({}, None, fail=True)
check("2 config failure, no viewer: every account (administrators)", allowed("333333333333") and scope is None)
allowed, scope, _ = scope_for({"enabled": False}, None)
check("8 org mode off: only this account (as in_scope)", allowed(A) and not allowed("222222222222") and scope == [A])
sel = {"enabled": True, "scope": "selected", "accounts": ["222222222222"]}
allowed, scope, _ = scope_for(sel, None)
check("8 selected: selected + this account, as common.in_scope", [allowed(a) for a in (A, "222222222222", "333333333333")] == [True, True, False]
      and all(allowed(a) == common.in_scope(a, {"organization": sel}) for a in (A, "222222222222", "333333333333")))
allowed, scope, _ = scope_for({"enabled": True, "scope": "all"}, ["222222222222"])
check("8 all + viewer: viewer only", allowed("222222222222") and not allowed(A) and scope == ["222222222222"])
allowed, scope, _ = scope_for(sel, ["333333333333"])
check("8 viewer outside the selected scope sees nothing", not allowed("333333333333") and scope == [])

# 3 organization resources owned by the stack are kept on a re-apply, also for configs written before "deployment" existed
console_api._trail_bucket_state = lambda create: {"orgTrailBucketExists": False, "orgTrailBucketPolicyExists": False}
old = {"enabled": True, "createOrgTrail": True, "createExternalAnalyzer": True, "createUnusedAnalyzer": True,
       "orgTrailBucketExists": False, "orgTrailBucketPolicyExists": False}
f = console_api._org_resource_flags(old, "management", True, {"ORGANIZATION", "ORGANIZATION_UNUSED_ACCESS"})
check("3 old config without deployment: own trail and analyzers kept", f["createOrgTrail"] and f["createExternalAnalyzer"] and f["createUnusedAnalyzer"], f)
f = console_api._org_resource_flags(dict(old, deployment="delegated"), "delegated", True, {"ORGANIZATION", "ORGANIZATION_UNUSED_ACCESS"})
check("3 same deployment: kept", f["createOrgTrail"] and f["createExternalAnalyzer"], f)
f = console_api._org_resource_flags({"enabled": False}, "management", True, {"ORGANIZATION"})
check("3 turning on with an existing (other) trail / analyzer: not created", not f["createOrgTrail"] and not f["createExternalAnalyzer"] and f["createUnusedAnalyzer"], f)
f = console_api._org_resource_flags(dict(old, deployment="management"), "delegated", True, {"ORGANIZATION"})
check("3 deployment changed: recomputed", not f["createOrgTrail"], f)

# 4 archive_guardduty is best effort as a whole
class GDErr:
    def list_detectors(s): raise bex.ClientError("ThrottlingException")
    def archive_findings(s, **k): raise AssertionError("not reached")
common.client = lambda n: GDErr()
try:
    r = common.archive_guardduty(GD["Id"])
    check("4 list_detectors failure does not escape", r is False, r)
except Exception as e:  # noqa: BLE001
    check("4 list_detectors failure does not escape", False, repr(e))

# 5 closing an incident outside the pipeline resolves its related findings and archives its own GuardDuty finding
calls = []
common.update_finding = lambda ref, **k: calls.append(("update", ref["Id"], k.get("workflow")))
common.archive_guardduty = lambda fid: calls.append(("archive", fid)) or True
common.audit = lambda *a, **k: None
item = {"incident_key": "k1", "status": "open", "finding_id": GD["Id"], "product_arn": GD["ProductArn"],
        "related": [{"id": "secloop-ct-1", "product_arn": "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default", "source": "secloop"},
                    {"id": "arn:aws:guardduty:us-east-1:111111111111:detector/d/finding/g2", "product_arn": "arn:aws:securityhub:us-east-1::product/aws/guardduty", "source": "guardduty"}]}
common.incidents = lambda: Tbl({"k1": item})
common.close_incident("k1", "manual_resolved", "user")
check("5 own GuardDuty finding archived", ("archive", GD["Id"]) in calls, calls)
check("5 related findings resolved", ("update", "secloop-ct-1", "RESOLVED") in calls and ("update", "arn:aws:guardduty:us-east-1:111111111111:detector/d/finding/g2", "RESOLVED") in calls, calls)
check("5 related GuardDuty finding archived", ("archive", "arn:aws:guardduty:us-east-1:111111111111:detector/d/finding/g2") in calls, calls)
calls.clear(); common.incidents = lambda: Tbl({"k1": dict(item, status="closed")})
common.close_incident("k1", "x", "y")
check("5 already closed: nothing resolved again", calls == [], calls)
check("5 GuardDuty product ARN recognised (no slash before product)", common.is_guardduty({"ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty"})
      and not common.is_guardduty({"ProductArn": "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default"}))

# 6 exposure: an interface whose groups fall into two chunks of 200 group IDs is listed once per group
groups = [{"GroupId": f"sg-{i:03d}", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]} for i in range(250)]
eni = {"NetworkInterfaceId": "eni-1", "Attachment": {"InstanceId": "i-1"}, "Groups": [{"GroupId": "sg-000"}, {"GroupId": "sg-210"}]}
class EC2:
    def get_paginator(s, n):
        def pag(**k):
            if n == "describe_security_groups":
                return [{"SecurityGroups": groups}]
            vals = set(k["Filters"][0]["Values"])
            return [{"NetworkInterfaces": [eni] if vals & {"sg-000", "sg-210"} else []}]
        return types.SimpleNamespace(paginate=pag)
out = {g["groupId"]: g for g in exposure.scan(EC2(), A, "us-east-1")}
check("6 interface listed once for each of its groups", len(out["sg-000"]["resources"]) == 1 and len(out["sg-210"]["resources"]) == 1,
      (len(out["sg-000"]["resources"]), len(out["sg-210"]["resources"])))

# 7 standards check: started asynchronously, result stored and read back
inv, puts = [], []
class Lam:
    def invoke(s, **k): inv.append(k); return {"StatusCode": 202}
class S3:
    def __init__(s, body=None, missing=False): s.body, s.missing = body, missing
    def get_object(s, **k):
        if s.missing:
            e = bex.ClientError("NoSuchKey"); e.response = {"Error": {"Code": "NoSuchKey"}}; raise e
        return {"Body": io.BytesIO(json.dumps(s.body).encode())}
    def put_object(s, **k): puts.append(k)
console_api.client = lambda n: Lam()
code, res = console_api.org_standards(["222222222222"], "admin")
check("7 API does not wait: 202 + requested", code == 202 and res.get("requested") and inv[-1].get("InvocationType") == "Event", (code, res, inv))
check("7 request carries accounts and requested", json.loads(inv[-1]["Payload"])["enable"] == ["222222222222"] and json.loads(inv[-1]["Payload"])["requested"] == res["requested"])
console_api.client = lambda n: S3(missing=True)
check("7 no result yet", console_api.org_standards_result() == {"generated": None, "accounts": []})
console_api.client = lambda n: S3({"generated": "2026-12-26T10:00:00.000Z", "requested": res["requested"], "accounts": []})
check("7 stored result read back", console_api.org_standards_result()["requested"] == res["requested"])
collect.client = lambda n: S3()
collect._org_standards = lambda ev: {"accounts": [{"account": "222222222222", "standards": [], "fsbp": False}]}
out = collect.org_standards_handler({"enable": ["222222222222"], "requested": "2026-12-26T10:00:00Z"}, None)
body = json.loads(puts[-1]["Body"])
check("7 handler stores result with requested + generated", puts[-1]["Key"] == "org/standards.json" and body["requested"] == "2026-12-26T10:00:00Z"
      and body["generated"] and body["accounts"][0]["account"] == "222222222222", body)
def boom(ev): raise RuntimeError("AccessDenied")
collect._org_standards = boom
collect.org_standards_handler({"requested": "r2"}, None)
check("7 handler failure stored as error (no endless wait)", "AccessDenied" in json.loads(puts[-1]["Body"]).get("error", ""), puts[-1]["Body"])

# 9 one GuardDuty band function for the hosted console and the local console server
for sev, want in (({"Product": 9.5}, "critical"), ({"Product": "7.2"}, "high"), ({"Label": "MEDIUM"}, "medium"), ({}, "low"), ({"Product": None, "Label": "CRITICAL"}, "critical")):
    check(f"9 gd_band {sev}", severity.gd_band({"Severity": sev}) == want and common.gd_band is severity.gd_band)
spec = importlib.util.spec_from_file_location("console_server", os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "console-server.py"))
cs = importlib.util.module_from_spec(spec); spec.loader.exec_module(cs)
row = cs._finding_row({"Severity": {"Product": "8.1", "Label": "HIGH"}, "ProductFields": {}}, "guardduty")
check("9 local server: numeric string severity -> gd:high", row["rule"] == "gd:high", row)
row = cs._finding_row({"Severity": {"Label": "CRITICAL"}, "ProductFields": {}}, "guardduty")
check("9 local server: label fallback -> gd:critical", row["rule"] == "gd:critical", row)

# 10 exposure scan reads accounts in parallel; findings and reconciliation stay per account; failures are per account
accts = [f"{i:012d}" for i in range(1, 9)]
collect.config = lambda: {"ingestion": {"sources": {"exposure_scan": True}}}
collect.org_enabled = lambda c: True
collect.org_accounts = lambda c: accts
collect.acct_client = lambda n, a: a
active, peak, lock = [0], [0], threading.Lock()
def fake_scan(ec2, acct, region):
    with lock:
        active[0] += 1; peak[0] = max(peak[0], active[0])
    time.sleep(0.2)
    with lock:
        active[0] -= 1
    if acct == accts[3]:
        raise RuntimeError("AccessDenied: role not deployed")
    return [{"account": acct, "region": region, "groupId": "sg-1", "groupName": "g", "vpcId": "v", "rules": [{"text": "TCP 22 0.0.0.0/0"}],
             "portClass": "sensitive", "services": ["SSH"], "level": "open", "reachable": False,
             "resources": [{"type": "EC2 实例", "id": "i-1", "publicIp": "", "ipv6": []}]}]
exposure.scan = fake_scan
imports, recons = [], []
collect.import_findings = lambda fs: imports.append(fs[0]["AwsAccountId"])
collect.reconcile_scan = lambda gen, ids, src, account=None: recons.append(account) or 0
collect.audit = lambda *a, **k: None
puts.clear(); collect.client = lambda n: S3()
t0 = time.time(); r = collect.exposure_handler({}, None); dt = time.time() - t0
check("10 accounts read in parallel", peak[0] > 1 and dt < 0.2 * len(accts), (peak[0], round(dt, 2)))
check("10 failed account recorded, others imported and reconciled", list(r["failed"]) == [accts[3]] and sorted(imports) == sorted(a for a in accts if a != accts[3])
      and sorted(recons) == sorted(imports), (r, imports, recons))
check("10 snapshot written with all groups", json.loads(puts[-1]["Body"])["groups"].__len__() == len(accts) - 1)
done()
