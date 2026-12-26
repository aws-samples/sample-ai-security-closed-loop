# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Lambda entry points (one code package, one handler per function)."""
from secloop import collect, pipeline, wecom

ct_collector = collect.ct_handler
idc_scanner = collect.idc_handler
iam_scanner = collect.iam_handler
report_leak = collect.report_leak_handler
org_standards = collect.org_standards_handler
exposure_scanner = collect.exposure_handler
triage = pipeline.triage
notify = pipeline.notify
digest = pipeline.digest
agent_start = pipeline.agent_start
agent_poll = pipeline.agent_poll
approval_request = pipeline.approval_request
approval_record = pipeline.approval_record
remediate_start = pipeline.remediate_start
remediate_status = pipeline.remediate_status
verify = pipeline.verify
close = pipeline.close
loop_failure = pipeline.loop_failure
sync_status = pipeline.sync_status
wecom_forwarder = wecom.handler


def console_api(event, ctx):
    from secloop import console_api as api   # only the console Lambda needs it
    return api.handler(event, ctx)
