# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Security groups open to the internet (0.0.0.0/0 or ::/0): rule parsing, port classification, and which resources use them.

Port classes (highest first):
  all        every port / every protocol
  sensitive  remote administration or data store ports (SSH, RDP, databases, caches, search, message brokers, ...)
  web        only 80 / 443
  other      anything else
"""
PUBLIC = ("0.0.0.0/0", "::/0")
WEB = {80, 443}
SENSITIVE = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 445: "SMB",
    1433: "SQL Server", 1434: "SQL Server", 1521: "Oracle", 2049: "NFS", 2375: "Docker", 2376: "Docker", 2379: "etcd", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5439: "Redshift", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 6443: "Kubernetes API",
    7001: "Cassandra", 8020: "HDFS", 8086: "InfluxDB", 8888: "Jupyter", 9042: "Cassandra", 9092: "Kafka", 9200: "Elasticsearch",
    9300: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB", 50070: "HDFS",
}
RANK = {"all": 3, "sensitive": 2, "web": 1, "other": 0}


def _range(proto, lo, hi):
    """Normalized rule range: proto "-1" (all) / "tcp" / "udp" / "icmp" / number; lo, hi ints or None."""
    proto = str(proto if proto is not None else "-1").lower()
    proto = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}.get(proto, proto)
    if proto == "-1" or (proto in ("tcp", "udp") and (lo in (None, -1) or (lo == 0 and hi == 65535))):
        return proto, None, None
    return proto, (int(lo) if lo is not None else None), (int(hi) if hi is not None else None)


def classify(rules):
    """rules: [{"proto", "from", "to", "cidr"}] -> (class, [sensitive service names])."""
    names, web_only = set(), True
    for r in rules:
        p, lo, hi = r["proto"], r["from"], r["to"]
        if p == "-1" or (p in ("tcp", "udp") and lo is None):
            return "all", ["全部端口"]
        if p not in ("tcp", "udp"):     # ICMP and other protocols
            web_only = False
            continue
        hi = hi if hi is not None else lo
        names |= {v for k, v in SENSITIVE.items() if lo <= k <= hi}
        web_only = web_only and lo == hi and lo in WEB
    if names:
        return "sensitive", sorted(names)
    return ("web" if rules and web_only else "other"), []


def port_text(r):
    if r["proto"] == "-1":
        return f"全部流量 {r['cidr']}"
    if r["proto"] in ("icmp", "icmpv6"):   # "ports" are the ICMP type / code; -1 = all types
        kind = "全部类型" if r["from"] in (None, -1) else f"类型 {r['from']}"
        return f"{r['proto'].upper()} {kind} {r['cidr']}"
    if r["from"] is None:
        return f"{r['proto'].upper()} 全部端口 {r['cidr']}"
    ports = str(r["from"]) if r["from"] == r["to"] or r["to"] is None else f"{r['from']}-{r['to']}"
    return f"{r['proto'].upper()} {ports} {r['cidr']}"


def rules_of_group(sg):
    """Public ingress rules of a DescribeSecurityGroups item."""
    out = []
    for p in sg.get("IpPermissions", []):
        proto, lo, hi = _range(p.get("IpProtocol"), p.get("FromPort"), p.get("ToPort"))
        for c in [x.get("CidrIp") for x in p.get("IpRanges", [])] + [x.get("CidrIpv6") for x in p.get("Ipv6Ranges", [])]:
            if c in PUBLIC:
                out.append({"proto": proto, "from": lo, "to": hi, "cidr": c})
    return out


def rules_of_event(d):
    """Public ingress rules added by a CloudTrail AuthorizeSecurityGroupIngress / ModifySecurityGroupRules event (failed calls ignored)."""
    if d.get("errorCode"):
        return []
    rp, out = d.get("requestParameters") or {}, []
    for p in ((rp.get("ipPermissions") or {}).get("items") or []):
        proto, lo, hi = _range(p.get("ipProtocol"), p.get("fromPort"), p.get("toPort"))
        cidrs = [x.get("cidrIp") for x in ((p.get("ipRanges") or {}).get("items") or [])]
        cidrs += [x.get("cidrIpv6") for x in ((p.get("ipv6Ranges") or {}).get("items") or [])]
        out += [{"proto": proto, "from": lo, "to": hi, "cidr": c} for c in cidrs if c in PUBLIC]
    req = rp.get("ModifySecurityGroupRulesRequest") or {}
    items = req.get("SecurityGroupRule") or []
    for item in (items if isinstance(items, list) else [items]):
        rule = (item.get("SecurityGroupRule") or {}) if isinstance(item, dict) else {}
        c = rule.get("CidrIpv4") or rule.get("CidrIpv6")
        if c in PUBLIC:
            proto, lo, hi = _range(rule.get("IpProtocol"), rule.get("FromPort"), rule.get("ToPort"))
            out.append({"proto": proto, "from": lo, "to": hi, "cidr": c})
    return out


def group_of_event(d):
    """Security group ID of the event (ModifySecurityGroupRules carries it as GroupId)."""
    rp = d.get("requestParameters") or {}
    req = rp.get("ModifySecurityGroupRulesRequest") or {}
    return rp.get("groupId") or req.get("GroupId") or ""


def resource_of_eni(eni):
    """What uses a network interface: EC2 instance, load balancer, RDS, Lambda, ... (from the ENI's type, description and requester)."""
    desc, itype = eni.get("Description", ""), eni.get("InterfaceType", "interface")
    att = eni.get("Attachment") or {}
    pub = (eni.get("Association") or {}).get("PublicIp", "")
    ipv6 = [x.get("Ipv6Address") for x in eni.get("Ipv6Addresses", []) if x.get("Ipv6Address")]
    kind, rid = "网络接口", eni.get("NetworkInterfaceId", "")
    if att.get("InstanceId"):
        kind, rid = "EC2 实例", att["InstanceId"]
    elif desc.startswith("ELB app/") or desc.startswith("ELB net/") or desc.startswith("ELB gwy/"):
        kind, rid = {"app": "应用负载均衡器", "net": "网络负载均衡器", "gwy": "网关负载均衡器"}[desc.split()[1].split("/")[0]], desc[4:]
    elif desc.startswith("ELB "):
        kind, rid = "经典负载均衡器", desc[4:]
    elif desc.startswith("RDSNetworkInterface"):
        kind = "RDS 数据库"
    elif desc.startswith("AWS Lambda VPC ENI") or itype == "lambda":
        kind, rid = "Lambda 函数", desc.replace("AWS Lambda VPC ENI-", "").rsplit("-", 5)[0] or rid
    elif "ElastiCache" in desc:
        kind = "ElastiCache"
    elif desc.startswith("arn:aws:ecs:"):
        kind, rid = "ECS 任务", desc
    elif "EFS mount target" in desc:
        kind = "EFS 挂载点"
    elif desc.startswith("AWS created network interface for directory"):
        kind, rid = "Directory Service", desc.rsplit(" ", 1)[-1]
    elif itype == "nat_gateway":
        kind = "NAT 网关"
    elif itype in ("vpc_endpoint", "gateway_load_balancer_endpoint"):
        kind, rid = "VPC 终端节点", (desc.rsplit(" ", 1)[-1] if desc.startswith("VPC Endpoint Interface vpce-") else rid)
    elif desc.startswith("Amazon EKS"):
        kind = "EKS"
    return {"type": kind, "id": rid, "eni": eni.get("NetworkInterfaceId", ""), "publicIp": pub, "ipv6": ipv6,
            "privateIp": eni.get("PrivateIpAddress", ""), "description": desc[:120]}


def scan(ec2, account, region):
    """Security groups with public ingress in one account / region and the resources that use them."""
    groups = [g for page in ec2.get_paginator("describe_security_groups").paginate() for g in page["SecurityGroups"]]
    open_groups = {g["GroupId"]: g for g in groups if rules_of_group(g)}
    users = {gid: [] for gid in open_groups}
    if open_groups:
        ids = list(open_groups)
        for i in range(0, len(ids), 200):   # filter values per call
            chunk = set(ids[i:i + 200])     # an interface with groups in several chunks is returned once per chunk
            for page in ec2.get_paginator("describe_network_interfaces").paginate(Filters=[{"Name": "group-id", "Values": sorted(chunk)}]):
                for eni in page["NetworkInterfaces"]:
                    res = resource_of_eni(eni)
                    for g in eni.get("Groups", []):
                        if g["GroupId"] in chunk:
                            users[g["GroupId"]].append(res)
    out = []
    for gid, g in open_groups.items():
        rules = rules_of_group(g)
        cls, names = classify(rules)
        res = users[gid]
        reachable = any(r["publicIp"] or r["ipv6"] for r in res)
        out.append({"account": account, "region": region, "groupId": gid, "groupName": g.get("GroupName", ""), "vpcId": g.get("VpcId", ""),
                    "rules": [dict(r, text=port_text(r)) for r in rules], "portClass": cls, "services": names,
                    "resources": res, "reachable": reachable, "level": level(cls, res, reachable)})
    return out


def level(cls, resources, reachable):
    """Exposure level of an open security group: what is open and whether anything with a public address uses it."""
    if not resources:
        return "unattached"
    if cls in ("all", "sensitive"):
        return "sensitive" if reachable else "open"
    return "web" if cls == "web" else "open"
