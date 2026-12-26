# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Mock console API for the README screenshots: serves web/dist and answers /api/* with made-up data only (no AWS access).
Binds 127.0.0.1:8811. usage: (cd web && npm run build) && python3 diagrams/tools/screenshots/mock.py web/dist"""
import datetime, http.server, json, os, random, sys
DIST = sys.argv[1]
SEC, WL, MGMT = "123456789012", "210987654321", "999988887777"
random.seed(7)
now = datetime.datetime(2026, 12, 26, 9, 30, tzinfo=datetime.timezone.utc)
iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000Z")
RULES = [("ct:root_usage", "HIGH", "根用户使用：ConsoleLogin"), ("cspm:IAM_21", "HIGH", "IAM.21 客户托管策略不含服务通配符"),
         ("aa:cross_account", "MEDIUM", "外部访问：跨账号"), ("iam:admin", "HIGH", "IAM 高权限：用户 ci-deployer 附加 AdministratorAccess"),
         ("ct:user_create", "LOW", "创建 IAM 用户 / 登录密码：temp-contractor"), ("ct:trail_tamper", "HIGH", "CloudTrail 被停用 / 删除 / 篡改：org-trail"),
         ("gd:high", "HIGH", "Credentials for instance role app-role were used from an external IP address."),
         ("gd:medium", "MEDIUM", "The EC2 instance i-0a1b2c3d4e5f60718 is communicating with a disallowed IP address."),
         ("ct:sg_open_world", "HIGH", "安全组对公网开放：sg-0123456789abcdef0"), ("exposure:open", "MEDIUM", "安全组对公网开放：sg-0fedcba9876543210（app-lb）· TCP 8443 0.0.0.0/0"),
         ("ct:console_no_mfa", "MEDIUM", "控制台登录未使用 MFA：ops-admin"), ("aa:unused", "LOW", "未使用的角色：legacy-batch-role")]
incidents = []
for d in range(14):
    day = now - datetime.timedelta(days=13 - d)
    for _ in range(random.randint(1, 5)):
        rule, label, title = random.choice(RULES)
        closed = random.random() < 0.45
        fs = day.replace(hour=random.randint(0, 23), minute=random.randint(0, 59))
        x = {"key": f"{random.getrandbits(64):016x}", "status": "closed" if closed else ("failed" if random.random() < 0.05 else "open"), "priority": label,
             "label": label, "rule": rule, "title": title, "first_seen": iso(fs), "last_seen": iso(fs + datetime.timedelta(minutes=random.randint(0, 600))),
             "occurrences": random.randint(1, 4), "account": random.choice([SEC, WL, WL])}
        if closed:
            x["closed_at"] = iso(fs + datetime.timedelta(hours=random.randint(1, 30))); x["closed_by"] = random.choice(["verify", "sync_status", "iam_scan"])
        if not closed and random.random() < 0.15:
            x["approval_status"] = "pending"
        incidents.append(x)
findings = []
for src, n in (("secloop", 22), ("access_analyzer", 6), ("iam_controls", 9), ("guardduty", 5)):
    for _ in range(n):
        lab = random.choice(["HIGH", "MEDIUM", "LOW"])
        rule = {"secloop": random.choice(["ct:root_usage", "ct:user_create", "iam:admin", "exposure:open"]), "access_analyzer": "aa:cross_account",
                "iam_controls": "cspm:IAM_21", "guardduty": random.choice(["gd:high", "gd:medium"])}[src]
        findings.append({"source": src, "rule": rule, "label": lab, "triaged": random.random() < 0.85, "workflow": "NOTIFIED", "account": random.choice([SEC, WL])})
execs = [{"name": f"exec-{i:04d}", "status": random.choice(["SUCCEEDED"] * 12 + ["RUNNING", "FAILED"]), "start": iso(now - datetime.timedelta(hours=i * 3))} for i in range(60)]
STATUS = {"mode": "cloud", "stack": "secloop", "stackStatus": "UPDATE_COMPLETE", "region": "us-east-1", "account": SEC, "caller": "security-admin",
          "groups": ["SecLoopAdmin"], "canUpdate": True, "scopedAccounts": None, "auditUri": f"s3://secloop-audit-{SEC}-us-east-1/ai-security-loop/"}
DASH = {"generated": iso(now), "account": SEC, "region": "us-east-1", "stack": "secloop", "scope": None, "findings": findings, "incidents": incidents,
        "executions": execs, "errors": []}
COST = {"period": "2026-12-01 ~ 2026-12-31", "monthToDate": 48.62, "forecast": 7.91, "estimatedMonth": 56.53, "cachedAt": iso(now),
        "byService": [{"service": s, "amount": a} for s, a in (("Security Hub CSPM", 19.84), ("AWS Config", 9.47), ("GuardDuty", 8.12), ("CloudTrail", 4.36),
                                                               ("Lambda", 2.05), ("DynamoDB", 1.88), ("S3", 1.43), ("Step Functions", 0.97), ("Access Analyzer", 0.5))],
        "notes": ["账号级：包含本账号中同类服务的其他用量；组织模式下成员账号的费用只在管理（付款）账号可见", "Cost Explorer 数据约每天更新，可能滞后 24 小时"]}
ORG = {"inOrganization": True, "isManagement": False, "deployment": "delegated", "orgId": "o-example1234", "managementAccount": MGMT, "enabled": True,
       "mode": "remediate", "scope": "selected", "selected": [WL], "securityHubAdmin": SEC, "securityHubMembers": 2, "missingDelegations": [], "bootstrapCommand": "",
       "accounts": [{"id": SEC, "name": "security-tooling", "status": "ACTIVE", "management": False, "self": True},
                    {"id": MGMT, "name": "management", "status": "ACTIVE", "management": True, "self": False},
                    {"id": WL, "name": "prod-app", "status": "ACTIVE", "management": False, "self": False},
                    {"id": "111122223333", "name": "sandbox", "status": "ACTIVE", "management": False, "self": False}],
       "stackSet": {"instances": 1, "byStatus": {"SUCCEEDED": 1}, "failed": []}, "lastTask": {}}
STD = {"generated": iso(now), "requested": "2026-12-26T09:30:00Z", "accounts": [{"account": SEC, "standards": ["aws-foundational-security-best-practices v1.0.0", "cis-aws-foundations-benchmark v3.0.0"], "fsbp": True},
                    {"account": WL, "standards": [], "fsbp": False}]}
R = lambda p, lo, hi, c="0.0.0.0/0": {"proto": p, "from": lo, "to": hi, "cidr": c, "text": (f"{p.upper()} {lo}" if lo == hi else f"{p.upper()} {lo}-{hi}") + f" {c}" if p != "-1" else f"全部流量 {c}"}
EXP = {"generated": iso(now), "region": "us-east-1", "accounts": [SEC, WL], "failed": {}, "groups": [
    {"account": WL, "region": "us-east-1", "groupId": "sg-0a11b22c33d44e55f", "groupName": "legacy-db-access", "vpcId": "vpc-0abc1234def567890",
     "rules": [R("tcp", 3306, 3306), R("tcp", 22, 22)], "portClass": "sensitive", "services": ["MySQL", "SSH"], "level": "sensitive", "reachable": True,
     "resources": [{"type": "EC2 实例", "id": "i-0123456789abcdef0", "eni": "eni-0aa11bb22cc33dd44", "publicIp": "203.0.113.24", "ipv6": [], "privateIp": "10.0.1.15", "description": ""}]},
    {"account": WL, "region": "us-east-1", "groupId": "sg-0fedcba9876543210", "groupName": "app-lb", "vpcId": "vpc-0abc1234def567890",
     "rules": [R("tcp", 443, 443), R("tcp", 443, 443, "::/0"), R("tcp", 8443, 8443)], "portClass": "other", "services": [], "level": "open", "reachable": True,
     "resources": [{"type": "应用负载均衡器", "id": "app/prod-web/50dc6c495c0c9188", "eni": "eni-0bb22cc33dd44ee55", "publicIp": "198.51.100.7", "ipv6": [], "privateIp": "10.0.2.20", "description": "ELB app/prod-web/50dc6c495c0c9188"},
                   {"type": "应用负载均衡器", "id": "app/prod-web/50dc6c495c0c9188", "eni": "eni-0cc33dd44ee55ff66", "publicIp": "198.51.100.8", "ipv6": [], "privateIp": "10.0.3.20", "description": "ELB app/prod-web/50dc6c495c0c9188"}]},
    {"account": SEC, "region": "us-east-1", "groupId": "sg-0123abc456def7890", "groupName": "web-public", "vpcId": "vpc-0def5678abc123456",
     "rules": [R("tcp", 80, 80), R("tcp", 443, 443)], "portClass": "web", "services": [], "level": "web", "reachable": True,
     "resources": [{"type": "EC2 实例", "id": "i-0fedcba9876543210", "eni": "eni-0dd44ee55ff66aa77", "publicIp": "192.0.2.50", "ipv6": [], "privateIp": "10.1.0.8", "description": ""}]},
    {"account": WL, "region": "us-east-1", "groupId": "sg-0aa1122bb3344cc55", "groupName": "batch-workers", "vpcId": "vpc-0abc1234def567890",
     "rules": [R("-1", None, None)], "portClass": "all", "services": ["全部端口"], "level": "open", "reachable": False,
     "resources": [{"type": "Lambda 函数", "id": "report-export", "eni": "eni-0ee55ff66aa77bb88", "publicIp": "", "ipv6": [], "privateIp": "10.0.4.33", "description": "AWS Lambda VPC ENI-report-export"}]},
    {"account": SEC, "region": "us-east-1", "groupId": "sg-0bb2233cc4455dd66", "groupName": "temp-debug", "vpcId": "vpc-0def5678abc123456",
     "rules": [R("tcp", 5432, 5432)], "portClass": "sensitive", "services": ["PostgreSQL"], "level": "unattached", "reachable": False, "resources": []}]}
API = {"/api/status": STATUS, "/api/config": {}, "/api/dashboard": DASH, "/api/cost": COST, "/api/org": ORG, "/api/org/standards": STD, "/api/exposure": EXP}


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=DIST, **k)
    def log_message(s, *a): pass
    def do_GET(s):
        path = s.path.split("?")[0]
        if path in API:
            b = json.dumps(API[path], ensure_ascii=False).encode(); s.send_response(200); s.send_header("Content-Type", "application/json"); s.end_headers(); s.wfile.write(b); return
        if path == "/config.js":
            s.send_response(200); s.send_header("Content-Type", "application/javascript"); s.end_headers(); s.wfile.write(b""); return
        return super().do_GET()


def _post(s):
    path = s.path.split("?")[0]
    out = {"/api/org/standards/check": {"state": "started", "requested": "2026-12-26T09:30:00Z"},
           "/api/org/standards": {"state": "started", "requested": "2026-12-26T09:30:00Z"},
           "/api/exposure/scan": {"state": "started"}, "/api/cost/refresh": COST}.get(path)
    b = json.dumps(out if out is not None else {"error": "mock: not supported"}, ensure_ascii=False).encode()
    s.send_response(202 if out is not None else 404); s.send_header("Content-Type", "application/json"); s.end_headers(); s.wfile.write(b)


H.do_POST = _post
http.server.ThreadingHTTPServer(("127.0.0.1", 8811), H).serve_forever()
