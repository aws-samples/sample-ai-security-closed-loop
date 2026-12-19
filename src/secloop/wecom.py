# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""③ 告警：SNS -> 企业微信群机器人。只有出站 HTTPS 调用；机器人 key 从 Secrets Manager 读取。"""
import http.client
import json
import re
import ssl
import urllib.parse

from botocore.exceptions import ClientError

from .common import audit, client, config, log

WECOM_HOST = "qyapi.weixin.qq.com"            # fixed HTTPS endpoint; only the robot key varies
WECOM_PATH = "/cgi-bin/webhook/send?key="
KEY_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")


def handler(event, _ctx):
    cfg = config()
    wc = cfg["notify"]["channels"]["wecom"]
    results = []
    for rec in event.get("Records", []):
        msg = json.loads(rec["Sns"]["Message"])
        if not wc.get("on") or "wecom" not in msg.get("channels", []):
            continue
        groups = [g for g in cfg["notify"]["groups"] if g["id"] in msg.get("groups", [])]
        contacts = {c["id"]: c for c in cfg["notify"]["contacts"]}
        for g in groups:
            robot = next((r for r in wc["robots"] if r["id"] == g.get("robot")), None)
            if not robot:
                continue
            mentions = " ".join(f"<@{contacts[m]['wecomUserId']}>" for m in g["members"] if m in contacts and contacts[m].get("wecomUserId")) if msg.get("mention") else ""
            body = {"msgtype": "markdown", "markdown": {"content": msg["text"] + ("\n" + mentions if mentions else "")}}
            try:
                key = client("secretsmanager").get_secret_value(SecretId=robot["secretName"])["SecretString"].strip()
            except ClientError as e:
                log.warning("robot %s secret unavailable (%s): dry-run", robot["id"], e.response["Error"]["Code"])
                results.append({"robot": robot["id"], "status": "dry_run_no_secret"})
                audit("alert", {"incident_key": msg.get("incident_key"), "channel": "wecom", "robot": robot["id"], "status": "dry_run_no_secret",
                                "message_preview": body["markdown"]["content"][:500]})
                continue
            if not KEY_RE.match(key):
                log.warning("robot %s secret is not a webhook key: skipped", robot["id"])
                results.append({"robot": robot["id"], "status": "invalid_key"})
                continue
            resp = _post(key, body)
            ok = resp.get("errcode") == 0
            results.append({"robot": robot["id"], "status": "sent" if ok else f"error {resp.get('errcode')}"})
            audit("alert", {"incident_key": msg.get("incident_key"), "channel": "wecom", "robot": robot["id"], "status": "sent" if ok else "error",
                            "errcode": resp.get("errcode")})
    return {"results": results}


def _post(key, body):
    conn = http.client.HTTPSConnection(WECOM_HOST, timeout=10, context=ssl.create_default_context())
    try:
        conn.request("POST", WECOM_PATH + urllib.parse.quote(key, safe=""), body=json.dumps(body, ensure_ascii=False).encode(),
                     headers={"Content-Type": "application/json"})
        return json.loads(conn.getresponse().read() or b"{}")
    finally:
        conn.close()
