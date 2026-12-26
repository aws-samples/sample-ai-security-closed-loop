# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Offline test harness: puts src/ on the path and replaces boto3 / botocore with stubs (no AWS calls, no credentials)."""
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))
b = types.ModuleType("boto3"); b.__path__ = []
b.client = lambda *a, **k: None; b.Session = lambda *a, **k: None; b.resource = lambda *a, **k: None
b.session = types.SimpleNamespace(Session=lambda **k: None)
dyn = types.ModuleType("boto3.dynamodb"); dyn.__path__ = []
cond = types.ModuleType("boto3.dynamodb.conditions")


class _K:
    def __init__(s, n): s.n = n
    def eq(s, v): return ("eq", s.n, v)


cond.Key = _K; cond.Attr = _K
bc = types.ModuleType("botocore"); ex = types.ModuleType("botocore.exceptions")
ex.ClientError = type("ClientError", (Exception,), {})
cfgm = types.ModuleType("botocore.config"); cfgm.Config = lambda *a, **k: None
sys.modules.update({"boto3": b, "boto3.dynamodb": dyn, "boto3.dynamodb.conditions": cond,
                    "botocore": bc, "botocore.exceptions": ex, "botocore.config": cfgm})
os.environ.setdefault("AWS_REGION", "us-east-1")

FAILED = [0]


def check(name, cond_ok, detail=""):
    print(("OK   " if cond_ok else "FAIL ") + name, "" if cond_ok else detail)
    FAILED[0] += not cond_ok


def done():
    print("FAILED:", FAILED[0])
    sys.exit(1 if FAILED[0] else 0)
