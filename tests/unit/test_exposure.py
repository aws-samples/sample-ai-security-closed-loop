# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Public exposure: rule parsing, port classes, ENI -> resource, levels, scan."""
from stub import check, done
from secloop import exposure as X

R = lambda p, lo, hi, c="0.0.0.0/0": {"proto": p, "from": lo, "to": hi, "cidr": c}  # noqa: E731
check("all traffic -> all", X.classify([R("-1", None, None)])[0] == "all")
check("tcp 0-65535 normalized to all", X._range("tcp", 0, 65535) == ("tcp", None, None) and X.classify([R(*X._range("tcp", 0, 65535))])[0] == "all")
check("ssh -> sensitive", X.classify([R("tcp", 22, 22)]) == ("sensitive", ["SSH"]))
check("range covering 3306 -> sensitive", "MySQL" in X.classify([R("tcp", 3000, 4000)])[1])
check("443 only -> web", X.classify([R("tcp", 443, 443)]) == ("web", []))
check("80 + 443 -> web", X.classify([R("tcp", 80, 80), R("tcp", 443, 443, "::/0")]) == ("web", []))
check("80-443 range covers RPC/NetBIOS -> sensitive", X.classify([R("tcp", 80, 443)])[0] == "sensitive")
check("8000-8010 -> other", X.classify([R("tcp", 8000, 8010)])[0] == "other")
check("8080 -> other", X.classify([R("tcp", 8080, 8080)])[0] == "other")
check("icmp -> other", X.classify([R("icmp", 8, -1)])[0] == "other")
check("web + ssh -> sensitive", X.classify([R("tcp", 443, 443), R("tcp", 22, 22)])[0] == "sensitive")
check("proto 6 -> tcp", X._range("6", 22, 22) == ("tcp", 22, 22))
sg = {"GroupId": "sg-1", "IpPermissions": [
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}, {"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "192.168.0.0/16"}], "UserIdGroupPairs": [{"GroupId": "sg-2"}]}]}
rs = X.rules_of_group(sg)
check("group: only public CIDRs, v4 + v6", [(r["proto"], r["from"], r["cidr"]) for r in rs] == [("tcp", 22, "0.0.0.0/0"), ("tcp", 443, "::/0")], rs)
ev = {"requestParameters": {"groupId": "sg-9", "ipPermissions": {"items": [
    {"ipProtocol": "tcp", "fromPort": 3389, "toPort": 3389, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}},
    {"ipProtocol": "tcp", "fromPort": 80, "toPort": 80, "ipRanges": {"items": [{"cidrIp": "203.0.113.0/24"}]}}]}}}
er = X.rules_of_event(ev)
check("event Authorize: public rule only", len(er) == 1 and er[0]["from"] == 3389 and X.group_of_event(ev) == "sg-9", er)
check("event with errorCode ignored", X.rules_of_event(dict(ev, errorCode="InvalidPermission.Duplicate")) == [])
mod1 = {"requestParameters": {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-7", "SecurityGroupRule": {"SecurityGroupRuleId": "sgr-1",
        "SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"}}}}}
check("event Modify (single rule)", len(X.rules_of_event(mod1)) == 1 and X.group_of_event(mod1) == "sg-7")
mod2 = {"requestParameters": {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-7", "SecurityGroupRule": [
        {"SecurityGroupRule": {"IpProtocol": "-1", "CidrIpv6": "::/0"}},
        {"SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "CidrIpv4": "10.0.0.0/8"}}]}}}
m2 = X.rules_of_event(mod2)
check("event Modify (list, one public)", len(m2) == 1 and m2[0]["proto"] == "-1" and m2[0]["cidr"] == "::/0", m2)
E = X.resource_of_eni
check("eni instance", E({"NetworkInterfaceId": "eni-1", "Attachment": {"InstanceId": "i-1"}, "Association": {"PublicIp": "1.2.3.4"}})["type"] == "EC2 实例")
check("eni alb", E({"NetworkInterfaceId": "eni-2", "Description": "ELB app/web/abc123"})["type"] == "应用负载均衡器")
check("eni nlb", E({"NetworkInterfaceId": "eni-2", "Description": "ELB net/n/abc"})["type"] == "网络负载均衡器")
check("eni classic elb", E({"Description": "ELB my-clb"})["type"] == "经典负载均衡器")
check("eni rds", E({"Description": "RDSNetworkInterface"})["type"] == "RDS 数据库")
check("eni lambda", E({"Description": "AWS Lambda VPC ENI-myfn-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d", "InterfaceType": "lambda"})["type"] == "Lambda 函数")
check("eni nat", E({"InterfaceType": "nat_gateway"})["type"] == "NAT 网关")
check("eni directory", E({"NetworkInterfaceId": "eni-3", "Description": "AWS created network interface for directory d-1234567890"})["id"] == "d-1234567890")
check("eni vpc endpoint id", E({"NetworkInterfaceId": "eni-4", "InterfaceType": "vpc_endpoint", "Description": "VPC Endpoint Interface vpce-08ab"})["id"] == "vpce-08ab")
check("eni unknown", E({"NetworkInterfaceId": "eni-9"})["type"] == "网络接口")
check("level: unattached", X.level("all", [], False) == "unattached")
check("level: sensitive + public", X.level("sensitive", [{}], True) == "sensitive")
check("level: sensitive, private only -> open", X.level("all", [{}], False) == "open")
check("level: web", X.level("web", [{}], True) == "web")
check("level: other", X.level("other", [{}], True) == "open")


class EC2:
    def get_paginator(self, n):
        class P:
            def paginate(s, **k):
                if n == "describe_security_groups":
                    return [{"SecurityGroups": [sg, {"GroupId": "sg-closed", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]}]
                assert k["Filters"][0]["Values"] == ["sg-1"], k
                return [{"NetworkInterfaces": [{"NetworkInterfaceId": "eni-1", "Attachment": {"InstanceId": "i-1"}, "Association": {"PublicIp": "1.2.3.4"},
                                                "Groups": [{"GroupId": "sg-1"}]}]}]
        return P()


out = X.scan(EC2(), "111111111111", "us-east-1")
check("scan: only open group, resource attached, level sensitive", len(out) == 1 and out[0]["groupId"] == "sg-1" and out[0]["resources"][0]["id"] == "i-1"
      and out[0]["level"] == "sensitive" and out[0]["reachable"], out)
check("port text", X.port_text(R("tcp", 22, 22)) == "TCP 22 0.0.0.0/0" and X.port_text(R("-1", None, None)) == "全部流量 0.0.0.0/0")
check("icmp all types text", X.port_text(R("icmpv6", -1, -1, "::/0")) == "ICMPV6 全部类型 ::/0")
check("icmp type text", X.port_text(R("icmp", 8, -1)) == "ICMP 类型 8 0.0.0.0/0")
done()
