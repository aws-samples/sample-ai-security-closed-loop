# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import sys, os, types
import stub  # noqa: F401  (src path + boto3 stubs)
os.environ.update(ACCOUNT_ID="111111111111", AWS_REGION="us-east-1", INCIDENTS_TABLE="t", STACK_NAME="secloop")
fail = 0
def check(n, c, d=""):
    global fail
    print(("OK   " if c else "FAIL ") + n, "" if c else d); fail += (not c)
from secloop import collect, common
class SH:
    def __init__(s, subs, err=None): s.subs, s.err, s.enabled = subs, err, []
    def get_enabled_standards(s):
        if s.err: raise RuntimeError(s.err)
        return {"StandardsSubscriptions": s.subs}
    def batch_enable_standards(s, StandardsSubscriptionRequests): s.enabled += StandardsSubscriptionRequests
fs = "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0"
cis = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0"
shs = {"111111111111": SH([{"StandardsArn": fs, "StandardsStatus": "READY"}]), "222222222222": SH([]),
       "333333333333": SH([{"StandardsArn": "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/3.0.0", "StandardsStatus": "READY"}]),
       "444444444444": SH([], err="AccessDenied"), "555555555555": SH([{"StandardsArn": fs, "StandardsStatus": "DELETING"}])}
audits = []
collect.config = lambda: {"organization": {"enabled": True, "managementAccount": "999999999999"}}
collect.org_enabled = lambda c: True
collect.org_accounts = lambda c: list(shs) + ["999999999999"]
collect.acct_client = lambda n, a: shs[a]
collect.client = lambda n: object()
collect.audit = lambda k, d: audits.append((k, d))
r = {x["account"]: x for x in collect.org_standards_handler({}, None)["accounts"]}
check("report: own account FSBP", r["111111111111"]["fsbp"] and r["111111111111"]["standards"] == ["aws-foundational-security-best-practices v1.0.0"], r["111111111111"])
check("report: no standard", r["222222222222"]["standards"] == [] and not r["222222222222"]["fsbp"])
check("report: CIS only counts as standard", r["333333333333"]["standards"] == ["cis-aws-foundations-benchmark v3.0.0"] and not r["333333333333"]["fsbp"])
check("report: error kept per account", "AccessDenied" in r["444444444444"].get("error", ""))
check("report: DELETING ignored", r["555555555555"]["standards"] == [])
check("report: management account skipped with note", "管理账号" in r["999999999999"].get("error", ""))
check("report only: nothing enabled", not any(s.enabled for s in shs.values()) and not audits)
r = {x["account"]: x for x in collect.org_standards_handler({"enable": ["222222222222", "333333333333", "555555555555", "777777777777", "999999999999"], "caller": "u"}, None)["accounts"]}
check("enable: no-standard account gets FSBP", shs["222222222222"].enabled == [{"StandardsArn": fs}] and r["222222222222"].get("enabled"))
check("enable: account with CIS untouched", shs["333333333333"].enabled == [])
check("enable: DELETING-only treated as none -> enabled", shs["555555555555"].enabled == [{"StandardsArn": fs}])
check("enable: unmanaged account ignored", "777777777777" not in r)
check("enable: audited per account", sorted(d["account"] for k, d in audits) == ["222222222222", "555555555555"], audits)
collect.org_enabled = lambda c: False
check("ruleset ARN parsed", collect._std_name(cis) == "cis-aws-foundations-benchmark v1.2.0", collect._std_name(cis))
check("org off -> error", "error" in collect.org_standards_handler({}, None))

# _remove_members
from secloop import console_api as api
class Pag:
    def __init__(s, items): s.items = items
    def paginate(s, **k): return [{"Members": s.items}]
class SHA:
    def __init__(s): s.calls = []
    def update_organization_configuration(s, **k): s.calls.append(("org", k))
    def get_paginator(s, n): return Pag([{"AccountId": a} for a in ("222222222222", "333333333333")])
    def disassociate_members(s, **k): s.calls.append(("dis", tuple(k["AccountIds"])))
    def delete_members(s, **k): s.calls.append(("del", tuple(k["AccountIds"])))
    def list_detectors(s): return {"DetectorIds": ["d1"]}
sh, gd = SHA(), SHA()
api.client = lambda n: {"securityhub": sh, "guardduty": gd}[n]
st = api._remove_members({"scope": "selected", "accounts": ["333333333333"]})
check("selected: only picked removed (SH)", ("dis", ("333333333333",)) in sh.calls and ("del", ("333333333333",)) in sh.calls and not any(c[0] == "org" for c in sh.calls), sh.calls)
check("selected: only picked removed (GD)", ("dis", ("333333333333",)) in gd.calls and not any(c[0] == "org" for c in gd.calls), gd.calls)
sh, gd = SHA(), SHA()
st = api._remove_members({"scope": "all"})
check("all: auto-enable off SH", ("org", {"AutoEnable": False, "AutoEnableStandards": "NONE"}) in sh.calls, sh.calls)
check("all: auto-enable off GD", ("org", {"DetectorId": "d1", "AutoEnableOrganizationMembers": "NONE"}) in gd.calls, gd.calls)
check("all: every member removed", ("del", ("222222222222", "333333333333")) in sh.calls and ("del", ("222222222222", "333333333333")) in gd.calls)
check("steps reported", len(st) == 2, st)
print("FAILED:", fail)
