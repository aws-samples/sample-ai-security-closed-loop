# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""SecLoop architecture (what is deployed today) -> diagrams/architecture.drawio + architecture.svg

usage: python3 diagrams/tools/gen_architecture.py      (then render the SVG to PNG, see diagrams/README.md)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flowdiag import BLUE, GREY, Diagram  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
d = Diagram("AI 驱动安全闭环（SecLoop）· 架构", "us-east-1 · 主栈 secloop + 控制台栈 secloop-console（组织模式另有 StackSet）· 箭头为实际调用 / 数据流向；所有 Lambda 从 AppConfig 读配置、写 S3 审计日志")
d.column("信号来源", [
    ("ct", "cloudtrail", "CloudTrail", "管理事件（多区域 trail；组织模式为组织 trail）"),
    ("iam", "iam", "IAM", "用户 / 角色 / 组及其策略（被扫描）"),
    ("idc", "identity-center", "IAM Identity Center", "权限集与账号分配（被扫描）"),
    ("aa", "access-analyzer", "IAM Access Analyzer", "外部访问 / 未使用访问"),
    ("cfg", "config", "AWS Config", "IAM 资源配置 → IAM.x 控制项"),
    ("leak", None, "人工报告疑似泄漏", "scripts/leak-response.sh report"),
])
d.column("① 汇聚", [
    ("eb_ct", "eventbridge", "EventBridge 规则", "12 条 secloop-ct-*；组织总线 secloop-org"),
    ("ct_col", "lambda", "ct-collector", "规则复核 → ASFF；再次发生重置 Workflow"),
    ("cnt", "dynamodb", "secloop-counters", "批量创建用户滑动窗口计数"),
    ("sched", "eventbridge", "EventBridge 定时", "按扫描间隔触发扫描器"),
    ("iam_scan", "lambda", "iam-scanner", "高权限身份；组织模式遍历所有账号"),
    ("idc_scan", "lambda", "idc-scanner", "高权限权限集分配"),
    ("leak_fn", "lambda", "report-leak", "人工报告 → ASFF"),
    ("sh", "security-hub", "Security Hub CSPM", "统一存储 · 组织模式为委派管理员"),
])
d.column("② 研判", [
    ("eb_find", "eventbridge", "Findings - Imported", "secloop/* · Access Analyzer · IAM.x"),
    ("sfn", "step-functions", "secloop-pipeline", "每条发现一次执行，编排 ②–⑤"),
    ("triage", "lambda", "triage", "规则标签 高 / 中 / 低 · 匹配剧本 · 去重 · 写回"),
    ("inc", "dynamodb", "secloop-incidents", "事件状态 · 审批令牌"),
    ("ag_fn", "lambda", "agent-start / agent-poll", "高标签的 CloudTrail 规则与泄漏报告"),
    ("agent", "devops-agent", "DevOps Agent", "只读调查报告，不改标签"),
])
d.column("③ 告警", [
    ("notify", "lambda", "notify", "按发现：立即 / 日报 / 不告警"),
    ("ses", "ses", "Amazon SES", "告警、待审批、结果、报告邮件"),
    ("sns", "sns", "SNS 主题", "secloop-alerts-high / medium / low / loop，供其他系统订阅"),
    ("digest", "lambda", "digest", "日报汇总（每天）"),
])
d.column("④ 处置", [
    ("appr", "lambda", "approval-request", "需审批时等待回调令牌；未批准不执行"),
    ("rem", "lambda", "remediate", "在发现所在账号启动并轮询"),
    ("ssm", "ssm-automation", "SSM Automation", "SecLoop-* / SecLoopOrg-* Runbook、AWSSupport-ContainIAMPrincipal"),
    ("bak", "s3", "隔离备份桶", "隔离前备份原配置，用于 Restore"),
    ("human", None, "人：scripts/approve.sh", "approve | reject（IAM 认证）"),
])
d.column("⑤ 验证留痕", [
    ("verify", "lambda", "verify / close", "直接复查资源 → RESOLVED + 归档"),
    ("eb_res", "eventbridge", "Findings resolved", "人工 RESOLVED / SUPPRESSED、来源归档"),
    ("sync", "lambda", "sync-status", "关闭事件 · 撤销待审批"),
    ("loopf", "lambda", "loop-failure", "任一步失败 → 闭环异常告警"),
    ("audit", "s3", "S3 审计日志", "所有组件写入 · Object Lock · SSE-KMS"),
])
d.band("控制台（栈 secloop-console）", [
    ("user", None, "安全管理员 / 运维", "浏览器"),
    ("cognito", "cognito", "Amazon Cognito", "托管登录 · MFA · 无自助注册"),
    ("cf", "cloudfront", "CloudFront + 私有 S3", "Cloudscape 控制台与看板"),
    ("api", "api-gateway", "HTTP API", "JWT 授权（Cognito）"),
    ("capi", "lambda", "console-api", "配置 · 看板 · 组织管理"),
    ("cfn", "cloudformation", "CloudFormation", "以服务角色更新主栈"),
    ("appcfg", "appconfig", "AppConfig", "config.json → 所有 Lambda"),
], note="“更新”：console-api 用页面上的配置生成模板 → CloudFormation 更新主栈 → AppConfig 部署新的 config.json。也可用本地服务 scripts/console-server.py（仅 127.0.0.1）。", stroke=BLUE)
d.band("组织模式（可选：组织管理账号部署，控制台一键开启）", [
    ("org", "organizations", "AWS Organizations", "根 OU 下全部账号，新账号自动加入"),
    ("ss", "cloudformation", "StackSet secloop-org-member", "部署到每个成员账号"),
    ("mrole", "iam", "成员账号资源", "secloop-org-member 角色 · SecLoopOrg-* Runbook · 处置执行角色"),
    ("mfwd", "eventbridge", "事件转发规则", "成员账号 CloudTrail 事件 → 组织总线 secloop-org"),
    ("mcfg", "config", "Config 记录器", "仅 IAM 资源；账号已有记录器时不创建"),
], note="采集、导入发现、处置与复测都通过 secloop-org-member 角色在发现所在账号执行；成员账号的发现汇聚到本账号的 Security Hub。", stroke=GREY, dashed=True)

for a, b in [("ct", "eb_ct"), ("eb_ct", "ct_col"), ("ct_col", "cnt"), ("ct_col", "sh"), ("sched", "iam_scan"), ("sched", "idc_scan"),
             ("iam", "iam_scan"), ("idc", "idc_scan"), ("aa", "sh"), ("cfg", "sh"), ("leak", "leak_fn"), ("iam_scan", "sh"), ("idc_scan", "sh"),
             ("leak_fn", "sh"), ("sh", "eb_find"), ("eb_find", "sfn"), ("sfn", "triage"), ("triage", "inc"), ("sfn", "ag_fn"), ("ag_fn", "agent"),
             ("sfn", "notify"), ("notify", "ses"), ("notify", "sns"), ("digest", "ses"), ("sfn", "appr"), ("appr", "rem"), ("rem", "ssm"),
             ("ssm", "bak"), ("human", "appr"), ("sfn", "verify"), ("sh", "eb_res"), ("eb_res", "sync"), ("sfn", "loopf"),
             ("user", "cognito"), ("cognito", "cf"), ("cf", "api"), ("api", "capi"), ("capi", "cfn"), ("cfn", "appcfg"),
             ("org", "ss"), ("ss", "mrole")]:
    d.edge(a, b)
d.layout()
d.check()
open(os.path.join(OUT, "architecture.drawio"), "w", encoding="utf-8").write(d.drawio("SecLoop 架构"))
open(os.path.join(OUT, "architecture.svg"), "w", encoding="utf-8").write(d.svg())
print(f"architecture: {len(d.nodes)} cards, {len(d.edges)} edges, {d.W:.0f}x{d.H:.0f}, check passed")
