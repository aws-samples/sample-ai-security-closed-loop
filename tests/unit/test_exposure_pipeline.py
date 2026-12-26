# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Public exposure in the pipeline and collector: labels, playbook, suggestion, CloudTrail classification, findings."""
import json
import os
from stub import check, done
os.environ.update(ACCOUNT_ID="111111111111")
from secloop import collect, pipeline  # noqa: E402

L = pipeline._label_rule
check("ct sensitive -> ct:sg_open_world", L({"ProductFields": {"secloop/portClass": "sensitive"}}, "sg_open_world") == "ct:sg_open_world")
check("ct all -> ct:sg_open_world", L({"ProductFields": {"secloop/portClass": "all"}}, "sg_open_world") == "ct:sg_open_world")
check("ct web -> ct:sg_open_web", L({"ProductFields": {"secloop/portClass": "web"}}, "sg_open_world") == "ct:sg_open_web")
check("ct other -> ct:sg_open_web", L({"ProductFields": {"secloop/portClass": "other"}}, "sg_open_world") == "ct:sg_open_web")
for lv in ("sensitive", "open", "web"):
    check(f"scan {lv}", L({"ProductFields": {"secloop/level": lv}}, "exposure_public") == "exposure:" + lv)
check("scan unknown level -> open", L({"ProductFields": {"secloop/level": "x"}}, "exposure_public") == "exposure:open")
s = pipeline._suggestion("sg_public", "sg-0123456789abcdef0", "111111111111")
check("suggestion lists public rules and revoke", "describe-security-group-rules" in s and "revoke-security-group-ingress --group-id sg-0123456789abcdef0" in s, s)
check("suggestion rejects bad id", pipeline._suggestion("sg_public", "sg-x; rm -rf", "1") == "")
cfg = {"routing": {"playbooks": [{"id": "pb_sg", "on": True, "match": "ct:sg_open_world / 公网暴露扫描"}]}}
check("playbook for ct rule", (pipeline._playbook(cfg, "sg_open_world") or {}).get("id") == "pb_sg")
check("playbook for scan", (pipeline._playbook(cfg, "exposure_public") or {}).get("id") == "pb_sg")
d = {"eventName": "AuthorizeSecurityGroupIngress", "awsRegion": "us-east-1", "requestParameters": {"groupId": "sg-0123456789abcdef0", "ipPermissions": {"items": [
     {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}}
arn, t, extra = collect._classify_inner("sg_open_world", d, "222222222222")
check("classify: SG ARN in event account", arn == "arn:aws:ec2:us-east-1:222222222222:security-group/sg-0123456789abcdef0" and t == "AwsEc2SecurityGroup", (arn, t))
check("classify: fields", extra["secloop/portClass"] == "sensitive" and extra["secloop/services"] == "SSH" and "TCP 22" in extra["secloop/ports"], extra)
d2 = {"eventName": "AuthorizeSecurityGroupIngress", "requestParameters": {"groupId": "sg-1", "ipPermissions": {"items": [
      {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}}
check("classify: private CIDR ignored", collect._classify_inner("sg_open_world", d2, "2") == (None, None, None))
g = {"account": "222222222222", "region": "us-east-1", "groupId": "sg-1", "groupName": "web", "vpcId": "vpc-1", "rules": [{"text": "TCP 22 0.0.0.0/0"}],
     "portClass": "sensitive", "services": ["SSH"], "resources": [{"type": "EC2 实例", "id": "i-1", "publicIp": "1.2.3.4", "ipv6": []}], "reachable": True, "level": "sensitive"}
f = collect._exposure_finding(g)
check("finding: member account, HIGH, level, rule, generator", f["AwsAccountId"] == "222222222222" and f["Severity"]["Label"] == "HIGH"
      and f["ProductFields"]["secloop/level"] == "sensitive" and f["ProductFields"]["secloop/rule"] == "exposure_public"
      and f["GeneratorId"] == "secloop/exposure/public_sg", json.dumps(f, ensure_ascii=False)[:300])
check("finding id stable per SG", collect._exposure_finding(g)["Id"] == f["Id"])
done()
