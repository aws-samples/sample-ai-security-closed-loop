# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Identity Center scan: unreadable accounts are skipped without failing the run, and no reconciliation then."""
import os
import types
from stub import check, done
os.environ.update(ACCOUNT_ID="111111111111")
from secloop import collect  # noqa: E402


class P:
    def __init__(s, f): s.f = f
    def paginate(s, **k): return s.f(**k)


class SSO:
    exceptions = types.SimpleNamespace(ValidationException=type("VE", (Exception,), {}))
    accounts = ["999999999999", "222222222222"]
    def list_instances(s): return {"Instances": [{"InstanceArn": "ia", "IdentityStoreId": "st"}]}
    def describe_permission_set(s, **k): return {"PermissionSet": {"Name": "Admin"}}
    def get_paginator(s, n):
        if n == "list_permission_sets": return P(lambda **k: [{"PermissionSets": ["ps1"]}])
        if n == "list_accounts_for_provisioned_permission_set": return P(lambda **k: [{"AccountIds": list(SSO.accounts)}])
        def la(**k):
            if k["AccountId"] == "999999999999": raise RuntimeError("AccessDenied: management account")
            return [{"AccountAssignments": [{"PrincipalType": "USER", "PrincipalId": "u1"}]}]
        return P(la)


class IDS:
    def describe_user(s, **k): return {"UserName": "alice"}


imported, recon, audits = [], [], []
collect.config = lambda: {"ingestion": {"sources": {"idc_scan": True}}}
collect.client = lambda n: {"sso-admin": SSO(), "identitystore": IDS()}[n]
collect.permission_set_risk = lambda sso, ia, ps, cfg: ["AdministratorAccess"]
collect.in_scope = lambda a, c=None: True
collect.import_findings = lambda f: imported.extend(f)
collect.reconcile_scan = lambda *a: recon.append(a) or 0
collect.high_priv_policies = lambda c: ["AdministratorAccess"]
collect.audit = lambda k, d: audits.append(d)
r = collect.idc_handler({}, None)
check("readable account produces finding", len(imported) == 1 and "222222222222" in imported[0]["Title"], [f["Title"] for f in imported])
check("unreadable account skipped, not fatal", "999999999999" in r["skipped_accounts"], r)
check("no reconciliation when accounts were skipped", recon == [], recon)
check("audit records skipped accounts", "999999999999" in audits[-1]["skipped_accounts"])
SSO.accounts = ["222222222222"]; imported.clear()
r = collect.idc_handler({}, None)
check("all readable -> reconciliation runs", len(recon) == 1 and r["skipped_accounts"] == {}, (recon, r))
done()
