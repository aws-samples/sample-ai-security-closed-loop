# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Organization mode: GuardDuty administrator and members (management / security account deployments)."""
import os
import types
from stub import check, done
os.environ.update(ACCOUNT_ID="111111111111", STACK_NAME="secloop")
from secloop import console_api as api  # noqa: E402
api.time.sleep = lambda s: None


class GD:
    def __init__(s, admins, det="d1", members=()): s.admins, s.det, s.calls, s.members = list(admins), det, [], list(members)
    def list_organization_admin_accounts(s): return {"AdminAccounts": [{"AdminAccountId": a, "AdminStatus": "ENABLED"} for a in s.admins]}
    def enable_organization_admin_account(s, AdminAccountId): s.calls.append(("enable", AdminAccountId)); s.admins.append(AdminAccountId)
    def list_detectors(s): return {"DetectorIds": [s.det] if s.det else []}
    def update_organization_configuration(s, **k): s.calls.append(("auto", k["AutoEnableOrganizationMembers"]))
    def get_paginator(s, n): return types.SimpleNamespace(paginate=lambda **k: [{"Members": s.members}])
    def create_members(s, DetectorId, AccountDetails): s.calls.append(("members", tuple(a["AccountId"] for a in AccountDetails)))


cfg = {"ingestion": {"sources": {"gd": True}}}
org = {"managementAccount": "111111111111", "delegated": []}
accts = [{"Id": "222222222222", "Email": "x@y"}]
g = GD([]); api.client = lambda n: g
out = api._guardduty_members(cfg, "all", ["222222222222"], accts, False, org)
check("mgmt, no admin: enables itself", ("enable", "111111111111") in g.calls, g.calls)
check("mgmt, no admin: members + auto-enable", ("members", ("222222222222",)) in g.calls and ("auto", "NEW") in g.calls, g.calls)
check("mgmt, no admin: steps reported", out[0].startswith("已把本账号设为 GuardDuty") and len(out) == 3, out)
g = GD(["999999999999"]); out = api._guardduty_members(cfg, "all", ["222222222222"], accts, False, org)
check("mgmt, other admin: untouched", g.calls == [] and "999999999999" in out[0], (g.calls, out))
g = GD(["111111111111"]); out = api._guardduty_members(cfg, "selected", ["222222222222"], accts, False, org)
check("mgmt, already admin: no enable, members added", ("enable", "111111111111") not in g.calls and ("members", ("222222222222",)) in g.calls, g.calls)
g = GD([], det=None); out = api._guardduty_members(cfg, "all", ["222222222222"], accts, False, org)
check("no detector: keeps admin step + message", len(out) == 2 and "detector" in out[1], out)
g = GD([]); out = api._guardduty_members(cfg, "all", ["222222222222"], accts, True, {"managementAccount": "999999999999", "delegated": []})
check("delegated, not GD admin: message, nothing changed", g.calls == [] and "org-bootstrap" in out[0], (g.calls, out))
check("GD source off: no-op", api._guardduty_members({"ingestion": {"sources": {"gd": False}}}, "all", [], accts, False, org) == [])
g = GD(["111111111111"], members=[{"AccountId": "222222222222", "RelationshipStatus": "Removed"}])
api._guardduty_members(cfg, "selected", ["222222222222"], accts, False, org)
check("removed member is added again", ("members", ("222222222222",)) in g.calls, g.calls)
g = GD(["111111111111"], members=[{"AccountId": "222222222222", "RelationshipStatus": "Enabled"}])
api._guardduty_members(cfg, "selected", ["222222222222"], accts, False, org)
check("enabled member not re-added", not any(c[0] == "members" for c in g.calls), g.calls)
done()
