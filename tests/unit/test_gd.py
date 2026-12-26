# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import sys, types, json, copy
import stub  # noqa: F401  (src path + boto3 stubs)
import os; os.environ["ACCOUNT_ID"]="111122223333"
from secloop import common, pipeline
A="111122223333"
class Tbl:
    def __init__(s): s.d={}
    def get_item(s,Key): return {"Item":copy.deepcopy(s.d[Key["incident_key"]])} if Key["incident_key"] in s.d else {}
    def put_item(s,Item): s.d[Item["incident_key"]]=copy.deepcopy(Item)
    def update_item(s,Key,UpdateExpression,ExpressionAttributeValues=None,**k):
        it=s.d.setdefault(Key["incident_key"],{"incident_key":Key["incident_key"]}); v=ExpressionAttributeValues or {}
        if "occurrences = occurrences + :one" in UpdateExpression: it["occurrences"]=it.get("occurrences",1)+1
        if "list_append" in UpdateExpression: it["related"]=it.get("related",[])+v[":r"]
    def query(s,IndexName,KeyConditionExpression):
        _,n,val=KeyConditionExpression; return {"Items":[copy.deepcopy(x) for x in s.d.values() if x.get(n)==val]}
T=Tbl(); notes=[]; audits=[]
pipeline.incidents=lambda: T
pipeline.update_finding=common.update_finding=lambda ref,**k: notes.append((ref["Id"],k))
pipeline.audit=lambda kind,data: audits.append((kind,data))
import importlib
mjs=json.load(open("/tmp/sl/v2/cfg-gd.json"))
mjs['analysis']['agent']['agentSpaceId']='space-1'
pipeline.config=lambda: mjs
def gd(id, typ, sev, res):
    return {"Id": f"arn:aws:guardduty:us-east-1:{A}:detector/det1/finding/{id}", "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
            "ProductName":"GuardDuty","GeneratorId": f"arn:aws:guardduty:us-east-1:{A}:detector/det1","AwsAccountId":A,"Types":[typ],
            "Severity":{"Product":sev,"Label":"HIGH"},"Title":typ,"Resources":[res],"UpdatedAt":"2026-12-24T09:00:00Z","ProductFields":{}}
def key(ptype,name,kid="ASIAXXXX"):
    return {"Type":"AwsIamAccessKey","Id":f"AWS::IAM::AccessKey:{kid}","Details":{"AwsIamAccessKey":{"PrincipalType":ptype,"PrincipalName":name}}}
ec2={"Type":"AwsEc2Instance","Id":f"arn:aws:ec2:us-east-1:{A}:instance/i-0123456789abcdef0"}
def ct(id, rule, actor):
    return {"Id":id,"ProductArn":f"arn:aws:securityhub:us-east-1:{A}:product/{A}/default","GeneratorId":f"secloop/ct/{rule}","AwsAccountId":A,
            "Title":rule,"Resources":[{"Id":f"arn:aws:cloudtrail:us-east-1:{A}:trail/t1"}],"UpdatedAt":"2026-12-24T08:59:00Z",
            "ProductFields":{"secloop/rule":rule,"secloop/source":"ct_detect","secloop/actor":actor}}
fails=0
def check(name, cond, info=""):
    global fails
    print(("OK   " if cond else "FAIL ")+name+("" if cond else f"  -> {info}")); fails+= (not cond)
# 1 bands
for sev,band in ((9.5,"critical"),(8.0,"high"),(5.0,"medium"),(2.0,"low")):
    check(f"band {sev}", common.gd_band({"Severity":{"Product":sev}})==band)
check("label gd:high -> HIGH", mjs['risk']['labels']['gd:high']=="HIGH" and mjs['risk']['labels']['gd:low']=="LOW")
# 2 IAM assumed role
T.d.clear(); d=pipeline.triage({"finding":gd("f1","TTPs/Credential Access/UnauthorizedAccess:IAMUser-InstanceCredentialExfiltration.OutsideAWS",8.0,key("AssumedRole","app-role"))},None)
check("IAM role: resource=role ARN", d.get("resource")==f"arn:aws:iam::{A}:role/app-role", d)
check("IAM role: playbook pb_gd_iam + approval", d["remediation"].get("playbook")=="pb_gd_iam" and d["remediation"]["approval_required"] and d["remediation"]["executable"], d["remediation"])
check("IAM role: label HIGH + investigate", d["priority"]=="HIGH" and d["investigate"], (d["priority"],d["investigate"]))
# 3 root / service-linked
T.d.clear(); d=pipeline.triage({"finding":gd("f2","TTPs/Initial Access/Policy:IAMUser-RootCredentialUsage",5.0,key("Root","root"))},None)
check("root: not executable", not d["remediation"]["executable"], d["remediation"])
T.d.clear(); d=pipeline.triage({"finding":gd("f3","TTPs/Persistence/Persistence:IAMUser-AnomalousBehavior",5.0,key("AssumedRole","AWSServiceRoleForCloudTrail"))},None)
check("service-linked role: not executable", not d["remediation"]["executable"], d["remediation"])
# 4 EC2 and S3
T.d.clear(); d=pipeline.triage({"finding":gd("f4","TTPs/Command and Control/CryptoCurrency:EC2-BitcoinTool.B!DNS",8.0,ec2)},None)
check("EC2: pb_gd_ec2 + instance id", d["remediation"].get("playbook")=="pb_gd_ec2" and d["instance_id"]=="i-0123456789abcdef0" and d["remediation"]["executable"], d)
check("EC2: runbook params", pipeline._runbook_params(d)=={"InstanceId":["i-0123456789abcdef0"],"Snapshot":["true"]})
T.d.clear(); d=pipeline.triage({"finding":gd("f5","TTPs/Exfiltration/Exfiltration:S3-AnomalousBehavior",5.0,{"Type":"AwsS3Bucket","Id":"arn:aws:s3:::b1"})},None)
check("S3: notify only", d["remediation"].get("playbook")=="pb_gd_other" and not d["remediation"]["executable"], d["remediation"])
# 5 dedup across temporary keys
T.d.clear(); a=gd("f6","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","ops","ASIA1")); b2=gd("f7","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","ops","ASIA2"))
check("same key across temp keys", common.incident_key_of(a)==common.incident_key_of(b2))
pipeline.triage({"finding":a},None); r=pipeline.triage({"finding":b2},None)
check("second is duplicate", r.get("skip") and "duplicate" in r.get("reason",""), r)
# 6 CT first, GD merges
T.d.clear(); notes.clear()
dc=pipeline.triage({"finding":ct("c1","trail_tamper",f"arn:aws:sts::{A}:assumed-role/ops/session1")},None)
r=pipeline.triage({"finding":gd("f8","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","ops"))},None)
check("GD merged into CT incident", r.get("skip") and "merged" in r["reason"] and r["incident_key"]==dc["incident_key"], r)
check("merged finding recorded", T.d[dc["incident_key"]].get("related",[{}])[0].get("source")=="guardduty", T.d[dc["incident_key"]].get("related"))
check("incident count unchanged", len(T.d)==1, len(T.d))
# 7 GD first, CT merges
T.d.clear()
dg=pipeline.triage({"finding":gd("f9","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",8.0,key("AssumedRole","ops"))},None)
r=pipeline.triage({"finding":ct("c2","trail_tamper",f"arn:aws:sts::{A}:assumed-role/ops/s2")},None)
check("CT merged into GD incident (CT label HIGH == GD HIGH)", r.get("skip") and r.get("incident_key")==dg["incident_key"], r)
# 8 negatives
T.d.clear(); pipeline.triage({"finding":ct("c3","trail_tamper",f"arn:aws:sts::{A}:assumed-role/ops/s3")},None)  # HIGH CT; GD low < high -> merge ok; test higher GD vs LOW CT:
T.d.clear(); pipeline.triage({"finding":ct("c4","user_create",f"arn:aws:sts::{A}:assumed-role/dev/s")},None)    # LOW
r=pipeline.triage({"finding":gd("f10","TTPs/Persistence/Persistence:IAMUser-AnomalousBehavior",8.0,key("AssumedRole","dev"))},None)
check("not merged when GD label higher", not r.get("skip"), r)
T.d.clear(); pipeline.triage({"finding":ct("c5","trail_tamper",f"arn:aws:sts::{A}:assumed-role/ops/s")},None)
r=pipeline.triage({"finding":gd("f11","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","other"))},None)
check("not merged for another principal", not r.get("skip"), r)
T.d.clear(); pipeline.triage({"finding":ct("c6","trail_tamper",f"arn:aws:sts::{A}:assumed-role/ops/s")},None)
r=pipeline.triage({"finding":gd("f12","TTPs/Discovery/Discovery:IAMUser-AnomalousBehavior",2.0,key("AssumedRole","ops"))},None)
check("not merged for non-overlapping activity", not r.get("skip"), r)
# 9 self caused
T.d.clear(); d=pipeline.triage({"finding":gd("f13","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","secloop-console-cfn"))},None)
check("self_caused flagged", d.get("self_caused") is True, d.get("self_caused"))
# 10 close resolves related + archives GD
arch=[]; pipeline.archive_guardduty=common.archive_guardduty=lambda fid: arch.append(fid) or True; pipeline.archive_own_finding=lambda *a,**k: None; pipeline._publish=lambda *a,**k: None
T.d.clear(); notes.clear()
dc=pipeline.triage({"finding":ct("c7","trail_tamper",f"arn:aws:sts::{A}:assumed-role/ops/s")},None)
pipeline.triage({"finding":gd("f14","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","ops"))},None)
dc["remediation"]["runbook"]="SecLoop-RestoreCloudTrail"
pipeline.close({"decision":dc,"outcome":"remediated","verification":{"passed":True,"detail":"ok"}},None)
resolved=[n for n in notes if n[1].get("workflow")=="RESOLVED"]
check("close: merged GD finding resolved", any("f14" in n[0] for n in resolved), resolved)
check("close: merged GD finding archived in GuardDuty", any("f14" in x for x in arch), arch)

# 11 resource chosen by finding type, not by order (real sample findings list the instance first)
T.d.clear(); d=pipeline.triage({"finding":dict(gd("f15","TTPs/Initial Access/UnauthorizedAccess:IAMUser-InstanceCredentialExfiltration.OutsideAWS",8.0,ec2),
                                   Resources=[ec2, key("IAMUser","GeneratedFindingUserName","GeneratedFindingAccessKeyId")])},None)
check("IAM type with instance first -> IAM principal", d["resource"]==f"arn:aws:iam::{A}:user/GeneratedFindingUserName" and d["remediation"].get("playbook")=="pb_gd_iam", (d["resource"], d["remediation"].get("playbook")))
T.d.clear(); d=pipeline.triage({"finding":dict(gd("f16","TTPs/Exfiltration/Exfiltration:S3-AnomalousBehavior",5.0,ec2),
                                   Resources=[ec2, key("IAMUser","u"), {"Type":"AwsS3Bucket","Id":"arn:aws:s3:::example-bucket1"}])},None)
check("S3 type -> bucket, notify", d["resource"]=="arn:aws:s3:::example-bucket1" and d["remediation"].get("playbook")=="pb_gd_other", (d["resource"], d["remediation"].get("playbook")))
check("S3 type -> resource_type bucket", d["resource_type"]=="AwsS3Bucket", d["resource_type"])
T.d.clear(); d=pipeline.triage({"finding":dict(gd("f17","TTPs/Execution/Execution:Runtime-SuspiciousCommand",8.0,ec2))},None)
check("Runtime type with instance -> EC2", d["remediation"].get("playbook")=="pb_gd_ec2", d["remediation"].get("playbook"))
# 12 single-account mode: another account's finding (Security Hub admin) is skipped
T.d.clear(); other=dict(gd("f18","TTPs/Defense Evasion/Stealth:IAMUser-CloudTrailLoggingDisabled",2.0,key("AssumedRole","x")), AwsAccountId="999988887777")
r=pipeline.triage({"finding":other},None)
check("single-account: other account skipped", r.get("skip") and "scope" in r.get("reason",""), r)
print("FAILED:",fails)
