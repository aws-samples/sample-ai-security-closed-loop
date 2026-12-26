# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Shared helpers: runtime config (AppConfig), audit log (S3), Security Hub, incidents (DynamoDB)."""
import datetime
import hashlib
import json
import logging
import os
import re
import time

import boto3
from botocore.exceptions import ClientError

from .severity import gd_band  # noqa: F401  (re-exported: pipeline / console_api import it from here)

log = logging.getLogger()
log.setLevel(logging.INFO)

REGION = os.environ.get("AWS_REGION", "us-east-1")
ACCOUNT = os.environ.get("ACCOUNT_ID", "")
AUDIT_BUCKET = os.environ.get("AUDIT_BUCKET", "")
AUDIT_PREFIX = os.environ.get("AUDIT_PREFIX", "ai-security-loop/")
INCIDENTS_TABLE = os.environ.get("INCIDENTS_TABLE", "")
PRODUCT_ARN = f"arn:aws:securityhub:{REGION}:{ACCOUNT}:product/{ACCOUNT}/default"

_clients = {}


def client(name):
    if name not in _clients:
        _clients[name] = boto3.client(name, region_name=REGION)
    return _clients[name]


# ---------------------------------------------------------------- organization mode: member accounts
MEMBER_ROLE = "secloop-org-member"
_member = {}


def product_arn(account=None):
    a = account or ACCOUNT
    return f"arn:aws:securityhub:{REGION}:{a}:product/{a}/default"


def acct_client(name, account=None):
    """Client for `account`: this account directly, any other account through its secloop-org-member role (organization mode).
    One assumed-role session per account (cached ~50 min), one client per service on it."""
    if not account or account == ACCOUNT:
        return client(name)
    hit = _member.get(account)
    if not hit or hit["exp"] < time.time():
        cr = client("sts").assume_role(RoleArn=f"arn:aws:iam::{account}:role/{MEMBER_ROLE}", RoleSessionName="secloop",
                                       DurationSeconds=3600)["Credentials"]
        hit = _member[account] = {"exp": time.time() + 3000, "clients": {}, "session": boto3.session.Session(
            aws_access_key_id=cr["AccessKeyId"], aws_secret_access_key=cr["SecretAccessKey"], aws_session_token=cr["SessionToken"], region_name=REGION)}
    if name not in hit["clients"]:
        hit["clients"][name] = hit["session"].client(name)
    return hit["clients"][name]


def org_enabled(cfg=None):
    return bool(((cfg or config()).get("organization") or {}).get("enabled"))


def finding_account(f):
    """Account that owns the finding's resource. Organization-level Access Analyzer findings carry the analyzer's
    (delegated admin) account in AwsAccountId and the real owner in ProductFields.ResourceOwnerAccount."""
    return str((f.get("ProductFields") or {}).get("ResourceOwnerAccount") or f.get("AwsAccountId") or ACCOUNT)


# ---------------------------------------------------------------- GuardDuty findings (through Security Hub CSPM)
def is_guardduty(f):
    return f.get("ProductName") == "GuardDuty" or f.get("ProductArn", "").endswith(":product/aws/guardduty")   # arn:aws:securityhub:<region>::product/aws/guardduty


def gd_context(f):
    """What a GuardDuty finding is about: type, kind (iam / ec2 / s3 / other), the acting IAM principal or the instance."""
    acct = finding_account(f)
    ctx = {"type": ((f.get("Types") or [""])[0]).split("/")[-1], "kind": "other", "principal": "", "principal_type": "",
           "access_key_id": "", "instance_id": "", "resource": "", "resource_type": ""}
    # what the finding is about comes from its type (ThreatPurpose:ResourceTypeAffected-ThreatFamily...), not from the order of
    # Resources: e.g. UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration lists the instance first and the credentials second
    affected = ctx["type"].split(":", 1)[-1].split("-")[0].split("/")[0]
    types = [r.get("Type", "") for r in f.get("Resources") or []]
    want = {"IAMUser": "AwsIamAccessKey", "EC2": "AwsEc2Instance", "S3": "AwsS3Bucket"}.get(affected)
    if not want and affected in ("Runtime", "Malware", "Execution") and "AwsEc2Instance" in types:
        want = "AwsEc2Instance"
    for r in sorted(f.get("Resources") or [], key=lambda r: r.get("Type") != want):   # the affected resource first
        t = r.get("Type", "")
        if want and t != want:
            continue
        if t == "AwsIamAccessKey":
            d = (r.get("Details") or {}).get("AwsIamAccessKey") or {}
            ptype, name = d.get("PrincipalType", ""), d.get("PrincipalName") or d.get("UserName") or ""
            ctx.update(kind="iam", principal_type=ptype)
            if ptype == "IAMUser" and name:
                ctx["principal"] = f"arn:aws:iam::{acct}:user/{name}"
                key = r.get("Id", "").split(":")[-1]
                ctx["access_key_id"] = key if key.startswith("AKIA") else ""
            elif ptype == "AssumedRole" and name:
                ctx["principal"] = f"arn:aws:iam::{acct}:role/{name}"
            elif ptype == "Root":
                ctx["principal"] = f"arn:aws:iam::{acct}:root"
            ctx.update(resource=ctx["principal"] or r.get("Id", ""), resource_type=t)
            break
        if t == "AwsEc2Instance":
            ctx.update(kind="ec2", instance_id=r.get("Id", "").split("/")[-1], resource=r.get("Id", ""), resource_type=t)
            break
        if t.startswith("AwsS3"):
            ctx.update(kind="s3", resource=r.get("Id", ""), resource_type=t)
            break
    if not ctx["resource"]:
        first = (f.get("Resources") or [{}])[0]
        ctx.update(resource=first.get("Id", ""), resource_type=first.get("Type", ""))
    return ctx


def archive_guardduty(finding_id):
    """Archive a GuardDuty finding after SecLoop closed its incident. A member account's finding is archived by the
    GuardDuty administrator (this account) through its own detector. Best effort: Security Hub already shows it resolved."""
    m = re.match(r"arn:aws:guardduty:[^:]+:(\d+):detector/([^/]+)/finding/(.+)$", finding_id or "")
    if not m:
        return False
    acct, det, fid = m.groups()
    try:
        gd = client("guardduty")
        if acct != ACCOUNT:
            det = (gd.list_detectors().get("DetectorIds") or [det])[0]
        gd.archive_findings(DetectorId=det, FindingIds=[fid])
        return True
    except Exception as e:  # noqa: BLE001 - e.g. not the member's administrator
        log.warning("GuardDuty archive of %s failed: %s", finding_id, e)
        return False


def principal_of(arn):
    """IAM principal ARN of an actor: assumed-role sessions -> their role (so CloudTrail actors and GuardDuty principals compare)."""
    m = re.match(r"arn:aws:sts::(\d+):assumed-role/([^/]+)/", arn or "")
    return f"arn:aws:iam::{m.group(1)}:role/{m.group(2)}" if m else (arn or "")


def org_scope(cfg=None):
    """Accounts SecLoop manages in organization mode: None = every account of the organization (scope "all"),
    otherwise the selected account IDs. This account (where SecLoop runs) is always in scope."""
    o = (cfg or config()).get("organization") or {}
    if not o.get("enabled") or o.get("scope", "all") != "selected":
        return None
    return {str(a) for a in o.get("accounts") or []} | {ACCOUNT}


def in_scope(account, cfg=None):
    """Whether events / findings of this account should be processed. Without organization mode only this account:
    a Security Hub administrator also receives its member accounts' findings."""
    c = cfg or config()
    if not ((c.get("organization") or {}).get("enabled")):
        return str(account) == ACCOUNT
    scope = org_scope(c)
    return scope is None or str(account) in scope


def org_accounts(cfg=None):
    """Active accounts of the organization that are in scope (this account first)."""
    scope = org_scope(cfg)
    out = [ACCOUNT]
    for page in client("organizations").get_paginator("list_accounts").paginate():
        out += [a["Id"] for a in page["Accounts"] if a["Status"] == "ACTIVE" and a["Id"] != ACCOUNT and (scope is None or a["Id"] in scope)]
    return out


def account_of_product(product):
    """arn:aws:securityhub:<region>:<account>:product/<account>/default -> account"""
    try:
        return product.split(":")[4]
    except IndexError:
        return ACCOUNT


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sha256(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


# ---------------------------------------------------------------- runtime config (AppConfig)
_cfg, _cfg_at, _token = None, 0.0, None


def config():
    """Latest config.json from AppConfig, cached for 60 s (the session's minimum poll interval)."""
    global _cfg, _cfg_at, _token
    if _cfg is not None and time.time() - _cfg_at < 60:
        return _cfg
    ac = client("appconfigdata")
    if _token is None:
        _token = ac.start_configuration_session(
            ApplicationIdentifier=os.environ["APPCONFIG_APP"],
            EnvironmentIdentifier=os.environ["APPCONFIG_ENV"],
            ConfigurationProfileIdentifier=os.environ["APPCONFIG_PROFILE"],
            RequiredMinimumPollIntervalInSeconds=60,
        )["InitialConfigurationToken"]
    r = ac.get_latest_configuration(ConfigurationToken=_token)
    _token = r["NextPollConfigurationToken"]
    body = r["Configuration"].read()
    if body:  # empty body = unchanged since last poll
        _cfg = json.loads(body)
    _cfg_at = time.time()
    if _cfg is None:
        raise RuntimeError("AppConfig returned no configuration")
    return _cfg




# ---------------------------------------------------------------- audit log (S3, write-once)
def audit(record_type, body):
    """Write one audit record. Content hash is the idempotency key: identical content is written once."""
    payload = dict(body, record_type=record_type, account_id=ACCOUNT)
    content = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    h = hashlib.sha256(content.encode()).hexdigest()
    t = datetime.datetime.now(datetime.timezone.utc)
    rec = {"record_id": h[:32], "content_sha256": h, "written_at": now_iso(), **payload}
    key = f"{AUDIT_PREFIX}record_type={record_type}/year={t:%Y}/month={t:%m}/day={t:%d}/{h}.json"
    try:
        client("s3").put_object(Bucket=AUDIT_BUCKET, Key=key, Body=json.dumps(rec, ensure_ascii=False, default=str).encode(),
                                ContentType="application/json", IfNoneMatch="*")
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("PreconditionFailed", "ConditionalRequestConflict"):
            raise
        log.info("audit duplicate skipped %s", key)
    return f"s3://{AUDIT_BUCKET}/{key}"


# ---------------------------------------------------------------- Security Hub
def import_findings(findings):
    """Import in the account each finding belongs to (Security Hub only accepts a finding from its own account);
    member findings then reach this account through the organization (delegated administrator)."""
    by = {}
    for f in findings:
        by.setdefault(f.get("AwsAccountId") or ACCOUNT, []).append(f)
    for acct, fs in by.items():
        sh = acct_client("securityhub", acct)
        for i in range(0, len(fs), 100):
            r = sh.batch_import_findings(Findings=fs[i:i + 100])
            if r.get("FailedCount"):
                raise RuntimeError(f"BatchImportFindings failed ({acct}): {r.get('FailedFindings')}")


def send_email(to, subject, text):
    """Send a plain-text alert with SES. Never raises: a failed alert must not fail the loop (the result goes to the audit log)."""
    frm = (config().get("notify", {}).get("ses") or {}).get("from", "")
    to = [x for x in (to or []) if x][:50]
    if not frm or not to:
        return {"status": "skipped", "reason": "no sender" if not frm else "no recipients"}
    try:
        r = client("sesv2").send_email(FromEmailAddress=frm, Destination={"ToAddresses": to},
                                       Content={"Simple": {"Subject": {"Data": subject[:200], "Charset": "UTF-8"},
                                                           "Body": {"Text": {"Data": text, "Charset": "UTF-8"}}}})
        return {"status": "sent", "message_id": r.get("MessageId", ""), "to": to}
    except Exception as e:  # noqa: BLE001
        log.warning("SES send failed: %s", e)
        return {"status": "failed", "error": str(e)[:300], "to": to}


def update_finding(ref, note=None, workflow=None, severity=None, fields=None):
    kw = {"FindingIdentifiers": [{"Id": ref["Id"], "ProductArn": ref["ProductArn"]}]}
    if note:
        kw["Note"] = {"Text": note[:512], "UpdatedBy": "secloop"}
    if workflow:
        kw["Workflow"] = {"Status": workflow}
    if severity:
        kw["Severity"] = {"Label": severity}
    if fields:
        kw["UserDefinedFields"] = {k: str(v)[:1024] for k, v in fields.items()}
    r = client("securityhub").batch_update_findings(**kw)
    if r.get("UnprocessedFindings"):
        raise RuntimeError(f"BatchUpdateFindings failed: {r['UnprocessedFindings']}")


ARCHIVE_FIELDS = ("SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Types", "CreatedAt", "Severity",
                  "Title", "Description", "Resources", "ProductFields", "Region", "FirstObservedAt", "LastObservedAt")


def archive_snapshot(f):
    """The fields needed to archive a finding later (stored with the incident at triage)."""
    return {k: f[k] for k in ARCHIVE_FIELDS if k in f}


def archive_own_finding(ref, compliance="PASSED", snapshot=None):
    """Our own (custom-product) findings: re-import with RecordState ARCHIVED after verification.
    Uses the snapshot taken at triage; the Security Hub search index can lag minutes behind an import (new accounts especially)."""
    if not ref["ProductArn"].endswith("/default"):
        return
    x = snapshot
    if not x:
        acct = account_of_product(ref["ProductArn"])
        for i in range(3):
            f = acct_client("securityhub", acct).get_findings(Filters={"Id": [{"Value": ref["Id"], "Comparison": "EQUALS"}],
                                                                       "ProductArn": [{"Value": ref["ProductArn"], "Comparison": "EQUALS"}]})["Findings"]
            if f:
                x = f[0]
                break
            time.sleep(5 * (i + 1))
        if not x:
            log.warning("archive: finding %s not found in account %s", ref["Id"], acct)
            return
    nf = archive_snapshot(x)
    nf.update(UpdatedAt=now_iso(), RecordState="ARCHIVED", Compliance={"Status": compliance})
    nf["ProductFields"] = {k: v for k, v in nf.get("ProductFields", {}).items() if not k.startswith("aws/")}
    import_findings([nf])


# ---------------------------------------------------------------- incidents (DynamoDB)
def incidents():
    return boto3.resource("dynamodb", region_name=REGION).Table(INCIDENTS_TABLE)


def incident_key_of(f):
    """Same key as triage: (generator, first resource, account). Control findings: generator = security control id."""
    if is_guardduty(f):   # GeneratorId is the detector; IAM findings carry a new temporary access key per session -> type + principal
        c = gd_context(f)
        return sha256("guardduty", c["type"], c["resource"], finding_account(f))
    return sha256(f.get("GeneratorId"), (f.get("Resources") or [{}])[0].get("Id"), finding_account(f))


def resolve_related(item, note):
    """The incident's own GuardDuty finding and the findings merged into it (correlation) are resolved with it, however the
    incident is closed (remediated and verified, rescan, status sync, notify-only)."""
    if (item.get("product_arn") or "").endswith(":product/aws/guardduty"):   # arn:aws:securityhub:<region>::product/aws/guardduty
        archive_guardduty(item.get("finding_id", ""))
    for rel in item.get("related") or []:
        try:
            update_finding({"Id": rel["id"], "ProductArn": rel["product_arn"]}, note=note, workflow="RESOLVED")
        except Exception as x:  # noqa: BLE001 - the merged finding may be gone; the incident itself is closed
            log.warning("could not resolve merged finding %s: %s", rel.get("id"), x)
        if rel.get("source") == "guardduty":
            archive_guardduty(rel["id"])


def close_incident(key, outcome, by):
    """Close an incident that was resolved outside the pipeline. Returns the previous item (or None)."""
    tbl = incidents()
    cur = tbl.get_item(Key={"incident_key": key}).get("Item")
    if not cur or cur.get("status") == "closed":
        return cur
    tbl.update_item(Key={"incident_key": key}, UpdateExpression="SET #s = :s, closed_at = :t, closed_by = :b REMOVE digest_pending",
                    ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":s": "closed", ":t": now_iso(), ":b": by})
    audit("incident_close", {"incident_key": key, "outcome": outcome, "closed_by": by})
    resolve_related(cur, f"[SecLoop] 随事件 {key[:12]} 一并关闭（{outcome}）")
    return cur


def reconcile_scan(generator, current_ids, source, account=None):
    """Scanner run finished: findings of this generator that are still ACTIVE but were not reported this time are resolved
    (the condition no longer exists) -> archive with Compliance PASSED, Workflow RESOLVED, close the incident."""
    sh = client("securityhub")
    stale = []
    for page in sh.get_paginator("get_findings").paginate(Filters={
            "GeneratorId": [{"Value": generator, "Comparison": "EQUALS"}], "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            "ProductArn": [{"Value": product_arn(account), "Comparison": "EQUALS"}]}):
        stale += [f for f in page["Findings"] if f["Id"] not in current_ids]
    t = now_iso()
    keep = ARCHIVE_FIELDS
    for i in range(0, len(stale), 100):
        batch = stale[i:i + 100]
        sh.batch_update_findings(FindingIdentifiers=[{"Id": f["Id"], "ProductArn": f["ProductArn"]} for f in batch], Workflow={"Status": "RESOLVED"},
                                 Note={"Text": f"[SecLoop] {source} 本轮扫描未再发现，确认已解决（{t}）", "UpdatedBy": "secloop"})
        nf = []
        for f in batch:
            x = {k: f[k] for k in keep if k in f}
            x.update(UpdatedAt=t, RecordState="ARCHIVED", Compliance={"Status": "PASSED"})
            x["ProductFields"] = {k: v for k, v in x.get("ProductFields", {}).items() if not k.startswith("aws/")}
            nf.append(x)
        import_findings(nf)
    for f in stale:
        key = incident_key_of(f)
        close_incident(key, "resolved_by_rescan", source)
        audit("verification", {"incident_key": key, "finding_ref": {"id": f["Id"], "updated_at": f.get("UpdatedAt")},
                               "recheck": source, "result": "passed", "detail": "本轮扫描未再发现"})
    return len(stale)
