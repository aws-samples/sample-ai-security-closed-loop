# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Deployment steps and what each one creates -> diagrams/deployment.drawio + deployment.svg"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flowdiag import Diagram  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
d = Diagram("SecLoop 部署步骤", "每一步部署什么：步骤 1–3 在同一个账号（us-east-1）执行；步骤 5 只在组织管理账号、需要纳管全部账号时执行", y0=104)
d.column("1 准备", [
    ("prep", None, "本机", "AWS CLI v2 · Python 3 · Node.js 18+ · 账号管理员凭证"),
    ("ovr", None, "config/overrides.json", "SES 发件地址、默认收件人、Agent Space ID 等环境值"),
    ("ses", "ses", "SES 发件身份", "先验证发件地址（沙箱中收件人也要验证）"),
])
d.column("2 deploy/deploy.sh", [
    ("pre", None, "preflight（只读）", "检查前置条件，列出缺失项；确认后才开启"),
    ("prq", "security-hub", "前置条件（缺失才建）", "Security Hub + FSBP · 多区域 trail · Access Analyzer × 2 · Config 记录器"),
    ("main", "cloudformation", "主栈 secloop", "采集 · 研判 · 告警 · 处置 · 复测 · 审计的全部资源"),
    ("cfg", "appconfig", "AppConfig", "config.json 运行时配置"),
])
d.column("3 deploy/deploy-console.sh", [
    ("cstk", "cloudformation", "控制台栈 secloop-console", "CloudFront + 私有 S3 · Cognito · HTTP API · console-api"),
    ("gate", None, "安全检查", "匿名访问 API 返回 401、站点桶不可直接访问，通过后才上传页面"),
    ("web", "cloudfront", "上传控制台", "web/（Cloudscape）构建产物 + config.js"),
])
d.column("4 创建用户并登录", [
    ("usr", "cognito", "Cognito 用户", "admin-create-user；SecLoopAdmin（可更新）/ SecLoopViewer（只读）"),
    ("login", None, "登录控制台", "改临时密码 · 绑定 TOTP · 查看看板 · 每页“更新”即更新主栈"),
])
d.column("5 可选：组织管理", [
    ("btn", "organizations", "“开启组织管理”", "仅组织管理账号；开启可信访问、Security Hub 委派管理员"),
    ("orgr", "cloudformation", "主栈新增", "组织事件总线 · 组织级 Access Analyzer · 组织 trail（没有时）"),
    ("ss", "cloudformation", "StackSet → 每个成员账号", "成员角色 · Runbook · 事件转发 · Config 记录器（没有时）"),
])
for a, b in [("prep", "ovr"), ("ovr", "ses"), ("ses", "pre"), ("pre", "prq"), ("prq", "main"), ("main", "cfg"), ("cfg", "cstk"), ("cstk", "gate"),
             ("gate", "web"), ("web", "usr"), ("usr", "login"), ("login", "btn"), ("btn", "orgr"), ("orgr", "ss")]:
    d.edge(a, b)
d.layout()
d.check()
open(os.path.join(OUT, "deployment.drawio"), "w", encoding="utf-8").write(d.drawio("SecLoop 部署步骤"))
open(os.path.join(OUT, "deployment.svg"), "w", encoding="utf-8").write(d.svg())
print(f"deployment: {len(d.nodes)} cards, {len(d.edges)} edges, {d.W:.0f}x{d.H:.0f}, check passed")
