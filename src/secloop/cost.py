# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Current-month cost of the AWS services SecLoop uses: actual month-to-date spend and the rest-of-month forecast
from Cost Explorer. Account level: other workloads using the same services are included, and in organization mode
the costs of member accounts appear only in the management (payer) account."""
import datetime

# Cost Explorer SERVICE dimension values of the services the stacks use
SERVICES = {
    "AWS Security Hub": "Security Hub CSPM", "Amazon GuardDuty": "GuardDuty", "AWS Config": "AWS Config",
    "AWS CloudTrail": "CloudTrail", "AWS IAM Access Analyzer": "Access Analyzer", "AWS Lambda": "Lambda",
    "AWS Step Functions": "Step Functions", "Amazon DynamoDB": "DynamoDB", "Amazon Simple Email Service": "SES",
    "Amazon Simple Notification Service": "SNS", "Amazon Simple Queue Service": "SQS", "AWS AppConfig": "AppConfig",
    "Amazon Simple Storage Service": "S3", "AWS Systems Manager": "Systems Manager", "Amazon EventBridge": "EventBridge",
    "CloudWatch Events": "EventBridge", "AmazonCloudWatch": "CloudWatch Logs", "Amazon CloudFront": "CloudFront",
    "Amazon Cognito": "Cognito", "Amazon API Gateway": "API Gateway", "AWS Key Management Service": "KMS",
    "AWS DevOps Agent": "DevOps Agent",
}


def month_cost(ce, today=None):
    """ce: a boto3 Cost Explorer client. Returns {"monthToDate", "forecast", "estimatedMonth", "byService", "period", "notes"}."""
    today = today or datetime.date.today()
    start = today.replace(day=1)
    nxt = (start + datetime.timedelta(days=32)).replace(day=1)
    flt = {"Dimensions": {"Key": "SERVICE", "Values": sorted(SERVICES)}}
    rows, mtd = {}, 0.0
    if today > start:   # Cost Explorer needs a non-empty period; on the 1st there is no month-to-date yet
        r = ce.get_cost_and_usage(TimePeriod={"Start": start.isoformat(), "End": today.isoformat()}, Granularity="MONTHLY",
                                  Metrics=["UnblendedCost"], Filter=flt, GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}])
        for t in r["ResultsByTime"]:
            for g in t["Groups"]:
                name = SERVICES.get(g["Keys"][0], g["Keys"][0])
                amt = float(g["Metrics"]["UnblendedCost"]["Amount"])
                rows[name] = rows.get(name, 0.0) + amt
                mtd += amt
    forecast, notes = 0.0, []
    try:
        f = ce.get_cost_forecast(TimePeriod={"Start": today.isoformat(), "End": nxt.isoformat()}, Granularity="MONTHLY",
                                 Metric="UNBLENDED_COST", Filter=flt)
        forecast = float(f["Total"]["Amount"])
    except Exception as e:  # noqa: BLE001 - e.g. not enough history in a new account
        notes.append(f"预测不可用（{type(e).__name__}）：新账号需要几天的费用数据")
    return {"period": f"{start.isoformat()} ~ {(nxt - datetime.timedelta(days=1)).isoformat()}",
            "monthToDate": round(mtd, 2), "forecast": round(forecast, 2), "estimatedMonth": round(mtd + forecast, 2),
            "byService": sorted(({"service": k, "amount": round(v, 2)} for k, v in rows.items() if v >= 0.005), key=lambda x: -x["amount"]),
            "notes": notes + ["账号级：包含本账号中同类服务的其他用量；组织模式下成员账号的费用只在管理（付款）账号可见",
                              "Cost Explorer 数据约每天更新，可能滞后 24 小时"]}
