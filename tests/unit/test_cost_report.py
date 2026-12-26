# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""deploy/cost_report.py: fixed AWS CLI commands, validated date range, no free-form options (Probe: dangerous-subprocess-use-audit)."""
import importlib.util
import json
import os
import types
from stub import check, done

spec = importlib.util.spec_from_file_location("cost_report", os.path.join(os.path.dirname(__file__), "..", "..", "deploy", "cost_report.py"))
C = importlib.util.module_from_spec(spec); spec.loader.exec_module(C)
calls = []
C.subprocess.run = lambda argv, **k: calls.append(argv) or types.SimpleNamespace(returncode=0, stdout='{"ResultsByTime": [], "Total": {"Amount": "1.5"}}', stderr="")
ce = C.CliCostExplorer()
flt = {"Dimensions": {"Key": "SERVICE", "Values": ["Amazon GuardDuty"]}}
ce.get_cost_and_usage(TimePeriod={"Start": "2026-12-01", "End": "2026-12-26"}, Granularity="MONTHLY", Metrics=["UnblendedCost"], Filter=flt,
                      GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}])
a = calls[-1]
check("usage: fixed command and options", a[:8] == ["aws", "ce", "get-cost-and-usage", "--region", "us-east-1", "--output", "json", "--time-period"]
      and a[9:11] == ["--granularity", "MONTHLY"] and a[11:] == ["--metrics", '["UnblendedCost"]', "--filter", json.dumps(flt), "--group-by", '[{"Type": "DIMENSION", "Key": "SERVICE"}]'], a)
check("usage: period as one JSON argument", json.loads(a[8]) == {"Start": "2026-12-01", "End": "2026-12-26"})
ce.get_cost_forecast(TimePeriod={"Start": "2026-12-26", "End": "2027-01-01"}, Granularity="MONTHLY", Metric="UNBLENDED_COST", Filter=flt)
b = calls[-1]
check("forecast: fixed command and metric", b[:3] == ["aws", "ce", "get-cost-forecast"] and "--metric" in b and b[b.index("--metric") + 1] == "UNBLENDED_COST", b)
check("granularity limited to MONTHLY / DAILY", ce.get_cost_forecast(TimePeriod={"Start": "2026-12-26", "End": "2027-01-01"}, Granularity="--profile x",
      Metric="UNBLENDED_COST", Filter=flt) is not None and calls[-1][calls[-1].index("--granularity") + 1] == "DAILY")
for bad in ({"Start": "2026-12-01; rm -rf /", "End": "2026-12-26"}, {"Start": "2026-12-01", "End": "2026-12-26", "Extra": "x"}, {"Start": "--profile", "End": "x"}):
    try:
        ce.get_cost_and_usage(TimePeriod=bad, Granularity="MONTHLY", Metrics=["UnblendedCost"], Filter=flt, GroupBy=[])
        check(f"invalid period rejected {bad}", False)
    except ValueError:
        check(f"invalid period rejected {list(bad)}", True)
try:
    ce.get_cost_forecast(TimePeriod={"Start": "2026-12-26", "End": "2027-01-01"}, Granularity="MONTHLY", Metric="UNBLENDED_COST", Filter=flt, Profile="x")
    check("extra option rejected", False)
except TypeError:
    check("extra option rejected", True)
C.subprocess.run = lambda argv, **k: types.SimpleNamespace(returncode=255, stdout="", stderr="AccessDenied")
try:
    ce.get_cost_forecast(TimePeriod={"Start": "2026-12-26", "End": "2027-01-01"}, Granularity="MONTHLY", Metric="UNBLENDED_COST", Filter=flt)
    check("CLI error raised", False)
except RuntimeError as e:
    check("CLI error raised", "AccessDenied" in str(e))
done()
