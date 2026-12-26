# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Print this month's cost of the services SecLoop uses (Cost Explorer, AWS CLI). usage: python3 -I deploy/cost_report.py"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from secloop.cost import month_cost  # noqa: E402


DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _period(tp):
    """TimePeriod as JSON after checking it is exactly {"Start": date, "End": date} (the values are passed to the CLI)."""
    if set(tp) != {"Start", "End"} or not all(isinstance(v, str) and DATE.match(v) for v in tp.values()):
        raise ValueError(f"invalid TimePeriod: {tp!r}")
    return json.dumps(tp)


def _result(p):
    if p.returncode:
        raise RuntimeError(p.stderr.strip()[-300:])
    return json.loads(p.stdout)


class CliCostExplorer:
    """The two Cost Explorer calls month_cost needs, through the AWS CLI (no boto3 needed locally).
    Fixed commands and options: only the validated date range and JSON-encoded filter / grouping are passed as argument values
    (no shell; each value is a single argv item)."""
    def get_cost_and_usage(self, TimePeriod, Granularity, Metrics, Filter, GroupBy):
        p = subprocess.run(["aws", "ce", "get-cost-and-usage", "--region", "us-east-1", "--output", "json",
                            "--time-period", _period(TimePeriod), "--granularity", "MONTHLY" if Granularity == "MONTHLY" else "DAILY",
                            "--metrics", json.dumps(list(Metrics)), "--filter", json.dumps(Filter), "--group-by", json.dumps(GroupBy)],
                           capture_output=True, text=True, timeout=60)
        return _result(p)

    def get_cost_forecast(self, TimePeriod, Granularity, Metric, Filter):
        p = subprocess.run(["aws", "ce", "get-cost-forecast", "--region", "us-east-1", "--output", "json",
                            "--time-period", _period(TimePeriod), "--granularity", "MONTHLY" if Granularity == "MONTHLY" else "DAILY",
                            "--metric", "UNBLENDED_COST" if Metric == "UNBLENDED_COST" else "BLENDED_COST", "--filter", json.dumps(Filter)],
                           capture_output=True, text=True, timeout=60)
        return _result(p)


def main():
    try:
        c = month_cost(CliCostExplorer())
    except Exception as e:  # noqa: BLE001
        print(f"== 当月费用：Cost Explorer 不可用（{str(e)[:160]}）")
        return
    print(f"== 当月费用（{c['period']}，SecLoop 用到的服务，美元）：截至今天 {c['monthToDate']:.2f} · 本月剩余预测 {c['forecast']:.2f} · 全月约 {c['estimatedMonth']:.2f}")
    for x in c["byService"][:8]:
        print(f"   {x['service']:<18} {x['amount']:>8.2f}")
    for n in c["notes"]:
        print(f"   注：{n}")


if __name__ == "__main__":
    main()
