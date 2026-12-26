# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Captures the README screenshots from the mock console (mock.py must be running). Needs a Chrome / chrome-headless-shell binary
(CHROME=...) and websocket-client. usage: CHROME=/path/to/chrome-headless-shell python3 shoot.py docs/images [name ...]"""
import base64, json, os, subprocess, sys, time, urllib.request
import websocket
OUT = sys.argv[1]
SHOTS = [  # name, route, height, js action before capture, wait seconds
    ("dashboard", "/dashboard", 1650, None, 6),
    ("exposure", "/exposure", 1050, None, 5),
    ("organization", "/organization", 830, "[...document.querySelectorAll('button')].find(b => b.textContent.trim() === '检查').click()", 6),
    ("sources", "/sources", 900, None, 4),
    ("risk-levels", "/risk", 900, None, 4),
    ("alerting", "/alerting", 900, None, 4),
    ("remediation", "/remediation", 900, None, 4),
    ("remediation-runbook", "/remediation", 900,
     "[...document.querySelectorAll('button,a')].filter(e => e.textContent.trim() === 'SecLoop-DetachAdminPolicy')[0].click()", 4),
]
p = subprocess.Popen([os.environ["CHROME"], "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                      "--remote-debugging-port=9334", "--window-size=1440,900", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(50):
        try: tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9334/json")); break
        except Exception: time.sleep(0.2)
    ws = websocket.create_connection([t for t in tabs if t["type"] == "page"][0]["webSocketDebuggerUrl"])
    n = [0]
    def call(m, **params):
        n[0] += 1; ws.send(json.dumps({"id": n[0], "method": m, "params": params}))
        while True:
            r = json.loads(ws.recv())
            if r.get("id") == n[0]: return r.get("result", {})
    for name, route, h, js, wait in [x for x in SHOTS if len(__import__("sys").argv) < 3 or x[0] in __import__("sys").argv[2:]]:
        call("Emulation.setDeviceMetricsOverride", width=1440, height=h, deviceScaleFactor=1, mobile=False)
        call("Page.navigate", url="about:blank"); time.sleep(0.3)
        call("Page.navigate", url="http://127.0.0.1:8811/#" + route); time.sleep(wait)
        if js:
            r = call("Runtime.evaluate", expression=js)
            if r.get("exceptionDetails"): print("JS error", name, r["exceptionDetails"].get("text"))
            time.sleep(8)   # the standards check polls its result every 5 s
        open(f"{OUT}/{name}.png", "wb").write(base64.b64decode(call("Page.captureScreenshot", format="png")["data"]))
        print("saved", name)
finally:
    p.terminate()
