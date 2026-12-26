# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Severity helpers without AWS SDK imports (shared by the Lambda functions and scripts/console-server.py)."""


def gd_band(f):
    """GuardDuty severity (Severity.Product, 1.0-10.0) -> critical / high / medium / low (GuardDuty's own bands)."""
    sev = (f.get("Severity") or {}).get("Product")
    try:
        v = float(sev)
    except (TypeError, ValueError):
        v = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 4.0}.get((f.get("Severity") or {}).get("Label"), 1.0)
    return "critical" if v >= 9 else "high" if v >= 7 else "medium" if v >= 4 else "low"
