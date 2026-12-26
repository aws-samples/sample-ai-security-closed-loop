# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Local console server: serves console/ and applies the configuration to the AWS account (CloudFormation via deploy/deploy.sh).

- Listens on 127.0.0.1 only (never reachable from other machines); uses the AWS credentials of the person running it.
- Rejects requests whose Host header is not this loopback address (DNS-rebinding defence) and state-changing requests
  without a same-origin Origin header and the X-SecLoop-Console header (cross-site request defence).
- One deployment at a time.

- /dashboard is read-only: Security Hub findings, the incidents table and pipeline executions (get / scan / list calls only).

usage: [STACK_NAME=secloop] [AWS_PROFILE=...] python3 -I scripts/console-server.py   then open http://127.0.0.1:8765/
       (build the console first: cd web && npm ci && npm run build)
"""
import http.server
import json
import os
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST, PORT = "127.0.0.1", int(os.environ.get("SECLOOP_CONSOLE_PORT", "8765"))
STACK = os.environ.get("STACK_NAME", "secloop")
REGION = os.environ.get("SECLOOP_REGION", "us-east-1")   # ignore ambient AWS_REGION: the stack runs in us-east-1
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
SITE = os.path.join(ROOT, "web", "dist")   # built console (cd web && npm ci && npm run build)
CTYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
          ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".woff": "font/woff"}


def static_file(path):
    """Resolve a URL path to a file inside web/dist (no traversal outside it); None if absent."""
    if path == "/config.js":   # hosted (Cognito) settings: never used locally
        return None
    rel = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
    full = os.path.realpath(os.path.join(SITE, rel))
    if not full.startswith(os.path.realpath(SITE) + os.sep) or not os.path.isfile(full):
        return None
    return full
CONFIG_PATH = os.path.join(ROOT, "build", "console-config.json")
job = {"state": "idle", "log": "", "started": None, "exit": None}
lock = threading.Lock()


def aws(*args, timeout=120):
    p = subprocess.run(["aws", *args, "--region", REGION, "--output", "json"], capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[:500])
    return json.loads(p.stdout or "{}")


def stack_outputs():
    s = aws("cloudformation", "describe-stacks", "--stack-name", STACK)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in s.get("Outputs", [])}, s["StackStatus"]


def deployed_config():
    out, _ = stack_outputs()
    tok = aws("appconfigdata", "start-configuration-session", "--application-identifier", out["AppConfigApp"],
              "--environment-identifier", out["AppConfigEnv"], "--configuration-profile-identifier", out["AppConfigProfile"])["InitialConfigurationToken"]
    tmp = os.path.join(ROOT, "build", "deployed-config.json")
    subprocess.run(["aws", "appconfigdata", "get-latest-configuration", "--configuration-token", tok, "--region", REGION, tmp],
                   check=True, capture_output=True)
    return json.load(open(tmp, encoding="utf-8"))


# ---------------------------------------------------------------- this month's cost (Cost Explorer, cached: it charges per request)
_COST = {"at": 0.0, "data": None}


def month_cost_local(force=False):
    """Same caching as the hosted console: one hour; a forced refresh at most once a minute."""
    age = time.time() - _COST["at"]
    if not _COST["data"] or age > 3600 or (force and age > 60):
        sys.path.insert(0, os.path.join(ROOT, "deploy"))
        from cost_report import CliCostExplorer, month_cost   # noqa: PLC0415
        try:
            _COST["data"], _COST["at"] = month_cost(CliCostExplorer()), time.time()
        except Exception as e:  # noqa: BLE001
            return {"error": f"Cost Explorer 不可用：{str(e)[:200]}"}
    return dict(_COST["data"], cachedAt=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_COST["at"])))


# ---------------------------------------------------------------- public exposure (latest scan written by secloop-exposure-scanner)
def exposure_local():
    out, _ = stack_outputs()
    p = subprocess.run(["aws", "s3", "cp", f"s3://{out['CodeS3Bucket']}/exposure/latest.json", "-", "--region", REGION],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        if "404" in p.stderr or "Not Found" in p.stderr or "NoSuchKey" in p.stderr:
            return {"generated": None, "groups": [], "accounts": [], "failed": {}}
        raise RuntimeError(p.stderr.strip()[:500])
    return json.loads(p.stdout)


def exposure_scan_local():
    p = subprocess.run(["aws", "lambda", "invoke", "--function-name", "secloop-exposure-scanner", "--invocation-type", "Event",
                        "--cli-binary-format", "raw-in-base64-out", "--payload", '{"manual": true}', os.devnull, "--region", REGION],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[:500])
    return {"state": "started"}


# ---------------------------------------------------------------- dashboard (read-only)
SEV_TO_LABEL = {"CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFORMATIONAL": "LOW"}
LEGACY = {"P1": "HIGH", "P2": "HIGH", "P3": "MEDIUM", "P4": "LOW"}
dash_cache = {"at": 0, "data": None}


def _findings(filters, limit=2000):
    return aws("securityhub", "get-findings", "--filters", json.dumps(filters), "--max-items", str(limit), timeout=180).get("Findings", [])


def _finding_row(f, source):
    udf, pf = f.get("UserDefinedFields") or {}, f.get("ProductFields") or {}
    rule = udf.get("secloop_rule")
    if not rule:
        cid = (f.get("Compliance") or {}).get("SecurityControlId", "")
        sev = (f.get("Severity") or {}).get("Product")
        band = ("critical" if float(sev) >= 9 else "high" if float(sev) >= 7 else "medium" if float(sev) >= 4 else "low") if isinstance(sev, (int, float)) else "low"
        rule = (("cspm:" + cid.replace(".", "_")) if cid.startswith("IAM.") else ("ct:" + pf["secloop/rule"]) if pf.get("secloop/rule")
                else ("gd:" + band) if source == "guardduty" else source)
    return {"source": source, "rule": rule, "label": udf.get("secloop_label") or SEV_TO_LABEL.get((f.get("Severity") or {}).get("Label"), "LOW"),
            "triaged": bool(udf.get("secloop_incident") or udf.get("secloop_label")), "workflow": (f.get("Workflow") or {}).get("Status", ""), "updated": f.get("UpdatedAt", "")}


def dashboard_data():
    ident = aws("sts", "get-caller-identity")
    acct, errors = ident["Account"], []
    active = [{"Comparison": "EQUALS", "Value": "ACTIVE"}]
    open_wf = [{"Comparison": "EQUALS", "Value": "NEW"}, {"Comparison": "EQUALS", "Value": "NOTIFIED"}]
    queries = {
        "secloop": {"GeneratorId": [{"Comparison": "PREFIX", "Value": "secloop/"}]},   # every account (organization mode included)
        "access_analyzer": {"ProductName": [{"Comparison": "EQUALS", "Value": "IAM Access Analyzer"}]},
        "iam_controls": {"ComplianceSecurityControlId": [{"Comparison": "PREFIX", "Value": "IAM."}],
                         "ComplianceStatus": [{"Comparison": "EQUALS", "Value": "FAILED"}]},
        "guardduty": {"ProductName": [{"Comparison": "EQUALS", "Value": "GuardDuty"}]},
    }
    findings = []
    for src, flt in queries.items():
        try:
            findings += [_finding_row(f, src) for f in _findings(dict(flt, RecordState=active, WorkflowStatus=open_wf))]
        except Exception as e:  # noqa: BLE001
            errors.append(f"Security Hub {src}: {str(e)[:200]}")
    incidents = []
    try:
        items = aws("dynamodb", "scan", "--table-name", "secloop-incidents", "--projection-expression",
                    "incident_key, #s, priority, #r, title, first_seen, last_seen, closed_at, closed_by, occurrences, approval_status, alert_when, decision",
                    "--expression-attribute-names", json.dumps({"#s": "status", "#r": "rule"}), timeout=180).get("Items", [])
        val = lambda x: next(iter(x.values())) if isinstance(x, dict) else x  # noqa: E731
        for it in items:
            r = {k: val(v) for k, v in it.items()}
            r["key"] = r.pop("incident_key", "")[:16]
            r["label"] = LEGACY.get(r.get("priority"), r.get("priority", "LOW"))
            r["occurrences"] = int(r.get("occurrences") or 1)
            try:
                dec = json.loads(r.pop("decision", None) or "{}")
            except ValueError:
                dec = {}
            if not r.get("rule"):   # incidents opened before the label change keep the rule only inside the decision
                rr = dec.get("label_rule") or dec.get("rule") or ""
                r["rule"] = rr.replace(".", "_") if rr.startswith("cspm:") else rr
            r["account"] = dec.get("account", "")
            if r.get("status") not in ("closed", "failed"):
                r.pop("closed_at", None); r.pop("closed_by", None)
            incidents.append(r)
    except Exception as e:  # noqa: BLE001
        errors.append(f"事件表: {str(e)[:200]}")
    execs = []
    try:
        arn = f"arn:aws:states:{REGION}:{acct}:stateMachine:secloop-pipeline"
        execs = [{"name": x["name"], "status": x["status"], "start": x.get("startDate"), "stop": x.get("stopDate")}
                 for x in aws("stepfunctions", "list-executions", "--state-machine-arn", arn, "--max-items", "200").get("executions", [])]
    except Exception as e:  # noqa: BLE001
        errors.append(f"Step Functions: {str(e)[:200]}")
    return {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "account": acct, "region": REGION, "stack": STACK,
            "findings": findings, "incidents": incidents, "executions": execs, "errors": errors}


def dashboard(refresh=False):
    with lock:
        if not refresh and dash_cache["data"] and time.time() - dash_cache["at"] < 60:
            return dash_cache["data"]
    data = dashboard_data()
    with lock:
        dash_cache.update(at=time.time(), data=data)
    return data


def write_config(cfg):
    if not isinstance(cfg, dict) or "ingestion" not in cfg or "routing" not in cfg:
        raise ValueError("not a SecLoop config.json")
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    cfg = {k: v for k, v in cfg.items() if k != "estimates"}
    json.dump(cfg, open(CONFIG_PATH, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


def run_deploy(confirm_enable):
    env = dict(os.environ, CONFIG_FILE=CONFIG_PATH, STACK_NAME=STACK, SECLOOP_REGION=REGION, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION)
    if confirm_enable:
        env["ENABLE_PREREQS"] = "yes"
    p = subprocess.Popen(["bash", os.path.join(ROOT, "deploy", "deploy.sh")], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in p.stdout:
        with lock:
            job["log"] = (job["log"] + line)[-20000:]
    p.wait()
    with lock:
        job["exit"] = p.returncode
        job["state"] = "succeeded" if p.returncode == 0 else "failed"


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "secloop-console"

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self):
        if self.headers.get("Host") not in ALLOWED_HOSTS:
            self._send(403, {"error": "forbidden host"})
            return False
        return True

    def _body(self):
        if self.headers.get("Origin") not in ORIGINS or self.headers.get("X-SecLoop-Console") != "1" \
                or not (self.headers.get("Content-Type") or "").startswith("application/json"):
            self._send(403, {"error": "cross-site request rejected"})
            return None
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
            self._send(413, {"error": "too large"})
            return None
        return json.loads(self.rfile.read(n) or b"{}")

    def log_message(self, fmt, *args):  # keep the terminal quiet except errors
        pass

    def do_GET(self):
        if not self._host_ok():
            return
        path = self.path.split("?")[0]
        try:
            f = None if path.startswith("/api/") else static_file(path)
            if f:
                return self._send(200, open(f, "rb").read(), CTYPES.get(os.path.splitext(f)[1], "application/octet-stream"))
            if path == "/api/status":
                ident = aws("sts", "get-caller-identity")
                _, st = stack_outputs()
                return self._send(200, {"mode": "server", "stack": STACK, "stackStatus": st, "region": REGION,
                                        "account": ident["Account"], "caller": ident["Arn"]})
            if path == "/api/dashboard":
                return self._send(200, dashboard(refresh="refresh=1" in self.path))
            if path == "/api/cost":
                return self._send(200, month_cost_local())
            if path == "/api/exposure":
                return self._send(200, exposure_local())
            if path == "/api/config":
                return self._send(200, deployed_config())
            if path == "/api/apply/status":
                with lock:
                    return self._send(200, {k: job[k] for k in ("state", "started", "exit")} | {"log": job["log"][-6000:]})
            self._send(404, {"error": "not found"})
        except Exception as e:  # noqa: BLE001
            self._send(500, {"error": str(e)[:500]})

    def do_POST(self):
        if not self._host_ok():
            return
        body = self._body()
        if body is None:
            return
        try:
            if self.path == "/api/preflight":
                write_config(body["config"])
                p = subprocess.run(["python3", "-I", os.path.join(ROOT, "deploy", "preflight.py"), CONFIG_PATH], capture_output=True, text=True,
                                   timeout=300, env=dict(os.environ, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION))
                return self._send(200, json.loads(p.stdout) if p.returncode == 0 else {"errors": [p.stderr[-500:]]})
            if self.path == "/api/exposure/scan":
                return self._send(202, exposure_scan_local())
            if self.path == "/api/cost/refresh":
                return self._send(200, month_cost_local(force=True))
            if self.path == "/api/apply":
                with lock:
                    if job["state"] == "running":
                        return self._send(409, {"error": "a deployment is already running"})
                    write_config(body["config"])
                    job.update(state="running", log="", started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), exit=None)
                threading.Thread(target=run_deploy, args=(bool(body.get("confirmEnable")),), daemon=True).start()
                return self._send(202, {"state": "running"})
            self._send(404, {"error": "not found"})
        except Exception as e:  # noqa: BLE001
            self._send(400, {"error": str(e)[:500]})


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SecLoop console: http://{HOST}:{PORT}/  (stack {STACK}, region {REGION}; listening on loopback only; Ctrl+C to stop)")
    srv.serve_forever()
