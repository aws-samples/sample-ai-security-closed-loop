# ai-security-closed-loop

AWS 上的 AI 驱动安全闭环（SecLoop）：身份与访问管理的安全发现统一汇聚到 Security Hub，按规则打标签（高 / 中 / 低），按发现发送 SES 告警邮件，用 SSM Automation 处置（自动或审批后执行），复测通过后关闭，全过程写入 S3 审计日志；高标签的攻击类事件交 DevOps Agent 做只读调查。

> **说明**：这是示例代码（sample code），用于演示如何用 AWS 服务构建安全闭环，按“现状”提供。在生产环境使用前，请按你自己的安全、合规与运维要求评估、测试和调整。部署会在你的账号中创建资源并产生费用；自动处置会修改 IAM 等资源，请先在非生产账号中验证。

## 目录
- [简介](#简介)
- [看板与控制台](#看板与控制台)
- [部署指南](#部署指南)
- [目录结构](#目录结构)
- [告警与处置流程](#告警与处置流程)
- [附录](#附录)

## 简介

![架构](diagrams/architecture.png)

**闭环的五个阶段**

| 阶段 | 做什么 | 主要组件 |
|---|---|---|
| ① 汇聚 | CloudTrail 实时检测规则、IAM / Identity Center 高权限扫描、Access Analyzer、IAM.x 控制项的发现统一进入 Security Hub | EventBridge · Lambda 采集器 · Security Hub CSPM |
| ② 研判 | 每条发现按规则打标签（不打分）；标签为“高”的 CloudTrail 规则与泄漏报告交 DevOps Agent 调查，Agent 只出报告、不改标签 | Step Functions `secloop-pipeline` · DynamoDB · DevOps Agent |
| ③ 告警 | 按发现设置告警时机（立即 / 日报 / 不告警）和告警人邮箱 | Amazon SES · SNS（供其他系统订阅） |
| ④ 处置 | 按处置剧本执行 SSM Runbook：自动执行、需审批（`scripts/approve.sh`）或仅通知 | SSM Automation |
| ⑤ 验证留痕 | 直接复查资源，通过后标记已解决并归档；人工在 Security Hub 处理的发现同步关闭；全过程写入审计日志 | Lambda · S3（Object Lock） |

**两类用户**
- **单个账号的运维**：在自己的账号部署，只管理该账号。
- **全部账号的安全管理员**：按 AWS 多账号最佳实践，在**独立的安全账号**部署 SecLoop；组织管理账号只运行一次授权脚本（`deploy/org-bootstrap.sh`），把安全账号注册为委派管理员。之后在安全账号控制台“组织管理”页开启组织管理，信号汇聚到安全账号，可选择纳管**全部账号**（含之后新加入的账号）或**选定账号**。也兼容直接部署在组织管理账号。两类部署可以并存。组织管理有两种模式，可随时切换：
  - **仅监测（Monitor，默认）**：汇聚、告警、DevOps Agent 调查，并在告警中给出处置建议（在该账号可直接执行的命令）；不在任何账号执行 Runbook，成员账号中也不部署处置执行角色和 Runbook。
  - **监测与处置（Remediate）**：在此基础上按处置剧本在发现所在账号执行 Runbook（自动或审批后）。

**设计要点**
- 所有运行时参数是一份 `config.json`（AppConfig 托管），在控制台修改后点“更新”即更新 CloudFormation 栈；也可以按 [配置命令手册](docs/配置命令手册.md) 用 AWS CLI 修改。
- 前置条件（Security Hub、trail、Access Analyzer、Config 记录器、FSBP 标准）先只读检查，只开启缺失的部分，并在开启前确认。
- AWS 资源统一使用前缀 `secloop`（组织模式成员账号中为 `secloop-org-*` / `SecLoopOrg-*`）。
- 当前不包含：Trusted Advisor 采集器、GuardDuty、CloudTrail Lake 聚合规则、企业微信告警（代码保留未部署）、带认证的审批页。

## 看板与控制台

控制台是 React + Cloudscape 单页应用，托管在 CloudFront + 私有 S3，经 Cognito 登录（MFA 必需，无自助注册）。截图使用虚构示例数据。

| 页面 | 内容 |
|---|---|
| **看板** | 按标签的未关闭事件、每日新增、按规则分布、Security Hub 活跃发现（按来源）、流水线执行、待审批与事件列表；每个图表可切换为表格；组织模式下可按账号筛选 |
| **组织管理** | 部署方式（独立安全账号 / 管理账号）、管理范围（全部账号 / 选定账号）、组织内账号及是否纳管、Security Hub 成员、StackSet 部署状态；“开启 / 关闭组织管理”“管理范围”“切换模式”；未授权时显示需要在管理账号运行的命令 |
| **信号来源** | 来源开关、扫描间隔、高权限策略清单、CloudTrail 检测规则 |
| **研判与 DevOps Agent** | Agent Space、调查优先级、轮询与超时、凭证泄漏默认回溯 |
| **风险等级** | 标签定义与每类发现的标签 |
| **告警** | SES 发件地址、默认收件人；按发现设置告警时机与告警人邮箱；日报与闭环异常收件人 |
| **处置方式** | 发现 · 通知方式（只读）· 执行方式 · Runbook（点开查看说明与脚本链接） |

每个配置页右上角有“更新”按钮：用页面上的全部配置更新主栈；打开页面时显示主栈当前生效的配置。只有 `SecLoopAdmin` 组可以更新，`SecLoopViewer` 只读。

![看板](docs/images/dashboard.png)

![公网暴露](docs/images/exposure.png)

| 处置方式（Runbook 说明卡片） | 告警（按发现） |
|---|---|
| ![处置方式](docs/images/remediation-runbook.png) | ![告警](docs/images/alerting.png) |
| **信号来源** | **风险等级** |
| ![信号来源](docs/images/sources.png) | ![风险等级](docs/images/risk-levels.png) |
| **组织管理** | **处置方式** |
| ![组织管理](docs/images/organization.png) | ![处置方式](docs/images/remediation.png) |

## 部署指南

![部署步骤](diagrams/deployment.png)

所有步骤在要管理的账号、`us-east-1` 执行（IAM、登录等全局服务事件只投递到 us-east-1；脚本固定使用 us-east-1，可用 `SECLOOP_REGION` 覆盖）。

### 第 1 步：准备
- 本机：AWS CLI v2、Python 3、Node.js 18+；该账号的管理员凭证（`aws sts get-caller-identity` 可用）。
- 验证 SES 发件身份（只能用已验证的地址或域名发信；SES 沙箱中收件人也要验证）：
  ```bash
  aws sesv2 create-email-identity --email-identity security-alerts@your-domain.com   # 收到验证邮件后点击链接
  ```
- 填写环境值（不提交到仓库）：
  ```bash
  cp config/overrides.example.json config/overrides.json
  # notify.ses.from（发件地址）、notify.defaultTo（默认收件人）、analysis.agent.agentSpaceId（DevOps Agent，可选）
  ```

### 第 2 步：部署主栈 `deploy/deploy.sh`
```bash
STACK_NAME=secloop deploy/deploy.sh
```
1. **前置条件检查（只读，`deploy/preflight.py`）**：列出已满足的项、警告和缺失项。缺失项需要确认后再运行：`ENABLE_PREREQS=yes STACK_NAME=secloop deploy/deploy.sh`。由栈开启（只在缺失时创建，删栈时保留）：
   - Security Hub CSPM，以及 FSBP 标准（IAM.x 控制项需要）
   - 多区域 CloudTrail trail + 私有日志桶
   - Access Analyzer 外部访问 / 未使用访问分析器
   - AWS Config 记录器（只记录 IAM 资源）+ 私有桶，由栈自动启动
2. **打包上传**：Lambda 代码包（含新版 boto3）上传到部署桶 `secloop-artifacts-<账号>-us-east-1`（私有、加密）。
3. **主栈 `secloop`**：

   | 部分 | 资源 |
   |---|---|
   | 汇聚 | 12 条 EventBridge 规则 `secloop-ct-*`、定时规则、Lambda `ct-collector` / `iam-scanner` / `idc-scanner` / `report-leak`、DynamoDB `secloop-counters` |
   | 研判 | EventBridge 规则（Findings - Imported）、Step Functions `secloop-pipeline`、Lambda `triage` / `agent-start` / `agent-poll`、DynamoDB `secloop-incidents` |
   | 告警 | Lambda `notify` / `digest` / `loop-failure`、SNS 主题 `secloop-alerts-high / medium / low / loop`、验证用 SQS |
   | 处置 | Lambda `approval-request` / `remediate`、SSM Runbook `SecLoop-*`、处置执行角色 `secloop-automation`、隔离备份桶 |
   | 验证留痕 | Lambda `verify` / `close` / `sync-status`、S3 审计桶（Object Lock、SSE-KMS、阻止公开访问、仅 TLS） |
   | 配置 | AppConfig（`config.json`）、各组件的 IAM 角色 |

   栈输出 `AuditLogS3Uri` 是审计日志位置。

### 第 3 步：部署控制台 `deploy/deploy-console.sh`
```bash
STACK_NAME=secloop deploy/deploy-console.sh
```
- 控制台栈 `secloop-console`：CloudFront + 私有 S3（OAC）、Cognito 用户池（MFA 必需、无自助注册、组 `SecLoopAdmin` / `SecLoopViewer`）、HTTP API（每条路由都要求 Cognito JWT）、Lambda `console-api`、CloudFormation 服务角色 `secloop-console-cfn`（“更新”按钮用它更新主栈）。
- 上传页面前先做安全检查：匿名访问 API 必须返回 401、站点桶不可直接访问；不通过则停止。
- 构建 `web/`（Cloudscape）并上传，输出控制台地址。

> `secloop-console-cfn` 只能管理主栈自己的 `secloop-*` 资源（权限按 CloudFormation 各资源类型所需的操作列出，不使用服务级通配符）。它只能创建或修改带权限边界 `secloop-permissions-boundary` 的 `secloop-*` 角色，不能修改该边界，也不能改动控制台自己的角色，因此通过“更新”产生的角色权限不会超出边界。权限边界在单独的栈 `<栈名>-boundary` 中，只由 `deploy/deploy.sh` 用管理员凭证部署；升级后的代码改动了边界时，需要重新运行 `deploy/deploy.sh`。`SecLoopAdmin` 组成员通过“更新”间接使用该角色（只能提交配置，模板由固定代码生成），只把可信的安全管理员加入该组。

### 第 4 步：创建用户并登录
```bash
aws cognito-idp admin-create-user --user-pool-id <UserPoolId> --username <邮箱> \
  --user-attributes Name=email,Value=<邮箱> Name=email_verified,Value=true
aws cognito-idp admin-add-user-to-group --user-pool-id <UserPoolId> --username <邮箱> --group-name SecLoopAdmin   # 只读用户：SecLoopViewer
```
组织模式下，如果只让某个成员账号的负责人看自己账号的情况，把用户加入 `SecLoopAccount-<12 位账号 ID>` 组（不要再加入 SecLoopAdmin / SecLoopViewer；可加入多个账号组）。这类用户只能看总览，数据只含所属账号的事件，不能看配置、审批或改动任何东西：
```bash
aws cognito-idp create-group --user-pool-id <UserPoolId> --group-name SecLoopAccount-<账号ID>   # 每个账号建一次
aws cognito-idp admin-add-user-to-group --user-pool-id <UserPoolId> --username <邮箱> --group-name SecLoopAccount-<账号ID>
```
用邮件中的临时密码登录控制台，设置新密码并绑定 TOTP 验证器。也可以不部署控制台，用本地服务：`STACK_NAME=secloop python3 -I scripts/console-server.py`（只监听 127.0.0.1:8765，使用运行者自己的凭证）。

### 第 5 步（可选）：开启组织管理
组织模式支持两种部署位置，`deploy/deploy.sh` 的用法相同（无需声明账号类型）；开启组织管理时，控制台自动识别当前账号是组织管理账号还是已授权的安全账号。

> **推荐：部署在独立的安全账号**（AWS SRA 中的 Security Tooling 账号）。理由：管理账号的权限覆盖整个组织（修改 SCP、移出或关闭账号），把安全工具放在管理账号里，SecLoop 的任何角色或控制台被攻破都接近组织最高权限；安全账号方式下管理账号只做一次授权，不运行 SecLoop，安全团队在安全账号内运维，职责分离。还没有安全账号时，按 [安全账号创建指南](docs/安全账号创建指南.md) 创建（含权限模型图）。

| | 安全账号部署（推荐） | 管理账号部署 |
|---|---|---|
| 第 1–4 步在哪个账号 | 安全账号 | 组织管理账号 |
| 一次性组织授权 | 在管理账号运行 `deploy/org-bootstrap.sh <安全账号 ID>`（见下） | 不需要：开启组织管理时 SecLoop 自己开启可信访问、把本账号设为 Security Hub 与 GuardDuty 委派管理员 |
| 开启组织管理 | 安全账号控制台“组织管理”页 | 管理账号控制台“组织管理”页（页面会提示建议改用安全账号） |
| StackSet | 以委派管理员身份创建（`CallAs=DELEGATED_ADMIN`） | 本账号创建（`CallAs=SELF`） |
| 管理账号本身的覆盖 | 只汇聚其 Security Hub 发现；需要实时检测 / IAM 扫描时在管理账号另部署一套单账号 SecLoop（见下方说明） | 由主栈完整覆盖 |
| GuardDuty 委派管理员 | `org-bootstrap.sh` 把安全账号设为 GuardDuty 委派管理员 | 开启组织管理时 SecLoop 把本账号设为 GuardDuty 委派管理员（已是其他账号时不改动并提示） |
| Identity Center 扫描 | `org-bootstrap.sh` 把安全账号注册为 IAM Identity Center 委派管理员后可用（区域内有组织实例时；已有其他委派管理员则跳过）；委派管理员读不到的账号（如管理账号）的分配会跳过，不影响其他账号 | 可用（组织实例在管理账号） |

**安全账号部署**：第 1–4 步在安全账号完成，然后：

1. **在组织管理账号运行一次授权脚本**（先只读预览，确认后执行；已完成的项会跳过）：
   ```bash
   deploy/org-bootstrap.sh <安全账号 ID>              # 预览
   CONFIRM=yes deploy/org-bootstrap.sh <安全账号 ID>  # 执行
   ```
   它开启 CloudFormation StackSets、Security Hub、Access Analyzer、CloudTrail、GuardDuty 的组织可信访问，并把安全账号注册为 StackSets、Security Hub（必需）、GuardDuty（推荐）以及 Access Analyzer、CloudTrail（按需）的委派管理员；区域内有 IAM Identity Center 组织实例时，还把安全账号注册为 Identity Center 委派管理员（供 Identity Center 扫描读取权限集与分配，`IDC=no` 跳过）。管理账号中不部署 SecLoop 资源，也不创建任何 IAM 角色。
2. **在安全账号控制台“组织管理”页点“开启组织管理”**，选择模式和管理范围（见下）。

**管理账号部署**：第 1–4 步在管理账号完成，然后直接在控制台“组织管理”页点“开启组织管理”。

开启组织管理时选择：
- **模式**：仅监测（纳管账号没有任何处置路径）/ 监测与处置；
- **管理范围**：**全部账号**（纳管组织内所有账号，新账号自动纳管）/ **选定账号**（在账号列表中勾选；新账号不会自动纳管，未选中账号的事件和发现被忽略；组织级 Access Analyzer 仍分析整个组织，但只处理所选账号资源的发现）。

开启后：纳管账号加入 Security Hub（以及 GuardDuty，若本账号是其委派管理员）；主栈新增组织事件总线 `secloop-org`（只接受本组织主体）、组织级 Access Analyzer 和组织 trail（没有时才建）、StackSet `secloop-org-member`。StackSet 在纳管账号部署：`secloop-org-member` 角色（只允许 SecLoop 所在账号的 SecLoop 角色扮演）、CloudTrail 事件转发规则、Config 记录器（已有时不创建）；监测与处置模式另外部署 `SecLoopOrg-*` Runbook 与处置执行角色。SecLoop 所在账号本身由主栈覆盖，不部署成员资源。

说明：
- **管理账号的覆盖（安全账号部署时）**：实时检测依赖每个账号中把 CloudTrail 事件转发到 `secloop-org` 的 EventBridge 规则，IAM 扫描和处置依赖账号中的 `secloop-org-member` 角色，二者都由 StackSet 部署；而服务托管的 StackSet 不能部署到组织管理账号（AWS 限制）。组织 trail 虽然记录管理账号的事件，但只写入 S3 用于审计，不能驱动实时检测。因此管理账号只汇聚其 Security Hub 发现（IAM.x 控制项等）。需要覆盖时，在管理账号**另部署一套单账号 SecLoop**（第 1–4 步，不开启组织管理）：它只处理管理账号自己的事件，并能做 Identity Center 扫描；管理账号的 Security Hub 发现会在两边各告警一次（不跨部署去重），可以接受，或在安全账号选“选定账号”时不勾选管理账号。不建议改为向管理账号部署可被安全账号扮演的角色，那会削弱两者之间的隔离。
- “管理范围”和“切换模式”可随时更改。切换为仅监测时，纳管账号中的处置执行角色与 Runbook 被删除，未完成的审批即使被批准也不执行。
- 开启后，“组织管理”页的“纳管账号的 Security Hub 安全标准”可检查各账号是否启用了安全标准（IAM.x 控制项需要），并为没有标准的账号开启 FSBP（需确认）。
- 关闭组织管理会删除 StackSet、组织事件总线，以及开启时创建的组织 trail 与组织级 Access Analyzer（trail 日志桶保留，再次开启时复用）。成员账号中的 Security Hub、GuardDuty 不会被关闭（仍在这些账号计费）；可勾选“同时移除 Security Hub / GuardDuty 成员关系”停止汇聚，是否关闭服务由各账号负责人决定（见手册 §12）。撤销授权（安全账号部署）：`CONFIRM=yes UNDO=yes deploy/org-bootstrap.sh <安全账号 ID>`。命令版见 [配置命令手册](docs/配置命令手册.md) §12。
- DevOps Agent 调查纳管账号的事件前，需要在 Agent Space 中关联这些账号。

### 验证与日常操作
```bash
scripts/scenarios.sh s1          # 审批路径：给测试用户附加 AdministratorAccess → 告警 + 待审批邮件
scripts/approve.sh <事件 ID> approve
scripts/scenarios.sh s2          # 自动路径：停用测试 trail → 自动恢复
scripts/scenarios.sh status      # 查看事件状态
scripts/scenarios.sh cleanup     # 删除 secloop-test-* 测试资源
```
- 修改配置：控制台各页“更新”，或按手册 §7 用 AppConfig 下发。
- 凭证泄漏响应：`scripts/leak-response.sh`（report / list-created / activity / contain / restore / disable-key / delete-key / delete-user；有改动的操作需要输入确认并写审计日志）。
- 删除：先删控制台栈，再删主栈（`aws cloudformation delete-stack`）；审计桶、前置条件资源为 Retain，需单独清理。


## 目录结构

| 路径 | 内容 |
|---|---|
| `console/model.js` | 共享配置模型：默认值、标签规则、处置剧本、Runbook 目录、校验；控制台与 `config/build_config.js` 共用 |
| `config/` | `build_config.js` 生成 `config.json`（默认值 + `overrides.json`）；`overrides.example.json` 为示例 |
| `deploy/preflight.py` | 前置条件只读检查，输出要开启的项与栈参数 |
| `deploy/build_template.py` | 由 `config.json` 生成主栈模板（含组织模式与成员账号模板） |
| `deploy/org-bootstrap.sh` | 在组织管理账号运行一次：开启可信访问，把安全账号注册为委派管理员（支持预览与撤销） |
| `deploy/deploy.sh` | 检查前置条件、打包代码、部署主栈 |
| `deploy/build_console_template.py`、`deploy/deploy-console.sh` | 控制台栈模板与部署（含匿名访问检查） |
| `src/handlers.py` | 所有 Lambda 的入口 |
| `src/secloop/collect.py` | 汇聚：CloudTrail 规则复核、IAM / Identity Center 扫描、泄漏报告 |
| `src/secloop/pipeline.py` | 研判、告警、审批、处置、复测、关闭、人工处理同步、闭环异常 |
| `src/secloop/common.py` | 配置读取、审计日志、Security Hub 导入 / 更新、成员账号访问、SES 发信 |
| `src/secloop/console_api.py` | 控制台 API：状态、配置、更新栈、看板数据、组织管理 |
| `src/secloop/wecom.py` | 企业微信转发（保留，当前不部署） |
| `web/` | 控制台与看板（React + Cloudscape；`npm ci && npm run build`） |
| `scripts/console-server.py` | 本地控制台服务（仅 127.0.0.1） |
| `scripts/approve.sh` · `scripts/leak-response.sh` · `scripts/scenarios.sh` | 审批 · 凭证泄漏响应 · 端到端测试场景 |
| `diagrams/` | 架构图与部署图（`.drawio` 可编辑，`.png` / `.svg` 预览）；`tools/` 为生成脚本 |
| `tests/` | 离线单元测试（不访问 AWS）：`tests/run.sh` |
| `docs/` | 配置命令手册（CLI 版）、安全账号创建指南、TA 与 CSPM 重叠分析；`images/` 为截图与权限模型图 |
| `LICENSE` · `THIRD-PARTY-LICENSES` · `CONTRIBUTING.md` · `CODE_OF_CONDUCT.md` | 许可（MIT-0）、第三方组件许可、贡献指南、行为准则 |

### GuardDuty 集成

- **汇聚**：GuardDuty 发现自动进入 Security Hub CSPM，规则 `secloop-findings-guardduty` 把它们送入同一条流水线。组织模式下安全账号是 GuardDuty 委派管理员（`org-bootstrap.sh` 设置），纳管账号加入 GuardDuty 成员，“全部账号”时新账号自动开启。
- **标签**：按 GuardDuty 严重度映射，“风险等级”页的 GuardDuty 四行（严重 / 高 / 中 / 低）可改；告警时机与收件人在“告警”页按同样四行设置。
- **处置**：按发现**类型**判断受影响的资源（`威胁目的:资源类型-名称`，不按 Resources 的顺序）：IAM 身份 → 隔离身份；EC2 → 隔离实例；其他 → 仅通知。默认都需审批。
- **与 CloudTrail 规则 / 扫描器的重复**：同一个 IAM 身份的同一类活动（例如停用 trail、根用户使用、异常创建密钥 / 用户、权限提升、凭证外泄），一方已有未关闭事件时，另一方的发现**合并**进该事件：不再单独告警、不再重复处置，事件关闭时一并标记已解决（GuardDuty 发现同时归档）。新发现标签更高时不合并，单独告警。对应关系见 `src/secloop/pipeline.py` 的 `GD_OVERLAP`。
- **去重**：GuardDuty 的 IAM 发现每个会话带一个新的临时访问密钥，事件按“发现类型 + 身份（用户 / 角色 ARN）+ 账号”去重，不按密钥。
- 由 SecLoop 自身角色产生的 GuardDuty 发现（如关闭组织管理时删除组织 trail）照常处理，告警中注明“可能由 SecLoop 自身操作产生”。

### 公网暴露（安全组 0.0.0.0/0）

- **实时告警**：CloudTrail 规则“安全组对 0.0.0.0/0 开放”匹配 `AuthorizeSecurityGroupIngress` / `ModifySecurityGroupRules` 中来源为 `0.0.0.0/0` 或 `::/0` 的入站规则，几秒内生成事件并按标签发邮件。端口分级：全部端口、管理端口（SSH、RDP、Telnet、VNC 等）、数据库与缓存 / 搜索 / 消息端口（MySQL、PostgreSQL、SQL Server、Oracle、Redis、MongoDB、Elasticsearch、Kafka 等）为高；只有 80 / 443 或其他端口为低。
- **公网暴露扫描**：定期（默认每 6 小时，“信号来源”页可改）列出所有对公网开放的安全组，以及使用它们的资源：按网卡识别 EC2 实例、应用 / 网络 / 经典负载均衡器、RDS、Lambda、ECS 任务、EFS、NAT 网关、VPC 终端节点等，并标出是否有公网 IPv4 / IPv6 地址。被资源使用的开放安全组生成一条 Security Hub 发现（`exposure:*` 标签）；规则收紧或不再被使用后，下次扫描自动关闭。组织模式下经各纳管账号的 `secloop-org-member` 角色（只读 `ec2:DescribeSecurityGroups` / `DescribeNetworkInterfaces`）扫描。只扫描 SecLoop 所在区域。
- **“公网暴露”页**：汇总卡片（开放的安全组、高风险安全组、使用开放安全组的资源、其中有公网地址的资源），可按安全组或按资源查看，按账号、级别过滤和搜索；SecLoopAdmin 可“立即扫描”。按账号只读的用户只能看到所属账号。
- **处置**：仅通知。告警中附命令：列出该安全组对公网开放的规则，确认后用 `revoke-security-group-ingress --security-group-rule-ids` 撤销不需要的规则。

### 当月费用

控制台看板的“当月费用”卡片、“更新”对话框，以及每次 `deploy/deploy.sh` 结束时，显示 SecLoop 用到的服务本月截至今天的费用、本月剩余预测与全月估计（Cost Explorer）。服务端缓存 1 小时，SecLoopAdmin 可点“刷新费用”立即重新读取（每分钟最多一次）。Cost Explorer 每次请求 0.01 美元（每次估算 2 次请求），数据每天更新数次、可能滞后 24 小时，因此更频繁地读取不会更准。按账号只读的用户看不到费用。这是账号级数据：包含本账号中同类服务的其他用量；组织模式下成员账号的费用只在管理（付款）账号可见。

## 告警与处置流程

每条发现进入 `secloop-pipeline` 后的处理过程：

```mermaid
flowchart TD
    A[发现导入 Security Hub] --> B{同一事件<br/>未关闭?}
    B -- 是，标签未升高 --> B1[只计次数，不重复告警]
    B -- 否 --> C[按规则打标签：高 / 中 / 低]
    C --> D{该发现的<br/>告警时机}
    D -- 立即 --> D1[SES 告警邮件]
    D -- 日报 --> D2[进入每日日报]
    D -- 不告警 --> D3[只记审计日志]
    C --> E{高标签，且来自<br/>CloudTrail 规则 / 泄漏报告?}
    E -- 是 --> E1[DevOps Agent 只读调查] --> E2[调查报告邮件 + 审计日志]
    C --> F{处置剧本的<br/>执行方式}
    F -- 仅通知 / 无 Runbook / 信息不全 --> F1[只通知，事件保持未关闭]
    F -- 需审批 --> G[待审批邮件] --> H{scripts/approve.sh}
    H -- reject --> F1
    H -- approve --> I
    F -- 自动执行 --> I[SSM Runbook<br/>在发现所在账号执行]
    I --> J{复测}
    J -- 通过 --> K[RESOLVED + 归档<br/>关闭事件，结果邮件]
    J -- 未通过 --> L[闭环异常邮件，需人工处理]
    I -. 任一步失败 .-> L
```

**不同情况下的结果**

| 情况（例子） | 标签 | 告警 | DevOps Agent | 处置 | 结束 |
|---|---|---|---|---|---|
| 授予管理员权限（`ct:admin_policy`） | 高 | 立即 | 调查 | 需审批 → 解除策略 | 复测通过后关闭 |
| CloudTrail 被停用（`ct:trail_tamper`） | 高 | 立即 | 调查 | 自动 → 恢复记录 | 复测通过后关闭 |
| 批量创建用户 / 人工报告泄漏 | 高 | 立即 | 泄漏调查（回溯窗口内的身份、操作时间线、处置清单） | 需审批 → 身份隔离；其余由人按报告执行 `leak-response.sh` | 复测通过后关闭 |
| 停用 MFA / 控制台登录未用 MFA | 中 | 立即 | — | 需审批 → 身份隔离 | 复测通过后关闭 |
| IAM 扫描：角色附加 AdministratorAccess | 高 | 立即 | —（配置类发现不调查） | 需审批 → 解除策略 | 复测通过，或下次扫描不再发现时自动归档 |
| 创建 IAM 用户（`ct:user_create`） | 低 | 日报 | — | 仅通知 | 人工在 Security Hub 处理 |
| Access Analyzer 未使用访问 | 低 | 日报 | — | 仅通知（Runbook 规划中） | 来源服务归档后自动关闭 |
| 人工在 Security Hub 标记已解决 / 已抑制 | — | — | — | 撤销待审批 | `sync-status` 关闭事件 |
| 采集 / 处置失败、复测未通过 | — | 闭环异常邮件 | — | — | 人工处理 |

需审批的动作未获批准永不执行（不设超时）。同一事件未关闭时不重复告警，标签升高时再告警。告警时机与收件人可在控制台“告警”页按发现修改，执行方式与 Runbook 在“处置方式”页修改。

**凭证泄漏响应**

```mermaid
sequenceDiagram
    participant CT as CloudTrail 规则 / 人工报告
    participant P as secloop-pipeline
    participant AG as DevOps Agent
    participant H as 安全人员
    CT->>P: 批量创建用户（5 分钟内超过 10 次）或 leak-response.sh report
    P->>H: 立即告警邮件（高）
    P->>AG: 泄漏调查（默认回溯 7 天，可指定起始时间）
    P->>H: 待审批：隔离该身份
    H->>P: scripts/approve.sh approve
    P->>P: AWSSupport-ContainIAMPrincipal（先备份原配置）→ 复测
    AG-->>H: 调查报告：新建身份、操作时间线、被改资源、处置清单
    H->>H: leak-response.sh contain / disable-key / delete-key / delete-user / restore
```

## 附录

### 信号来源

| 来源 | 说明 | 默认 |
|---|---|---|
| IAM 控制项 IAM.1–28 | 凭证轮换、MFA、未使用凭证、策略过宽、密码策略 | 开启 |
| Access Analyzer 外部访问 | 跨账号/公开访问的资源与角色 | 开启 |
| Access Analyzer 未使用访问 | 未使用角色、权限、凭证（含 AWSReservedSSO_*） | 开启 |
| Identity Center 高权限分配扫描 | 哪些用户 / 组被分配了包含高权限策略的权限集（按权限集实际附加的策略判断） | 开启 |
| IAM 高权限扫描 | IAM 用户 / 角色 / 组附加了高权限策略（含经组继承、内联 *:*）；单账号，多账号需各账号只读角色 | 开启 |
| 公网暴露扫描 | 安全组中来源为 0.0.0.0/0 或 ::/0 的入站规则、开放的端口、使用这些安全组的资源（EC2、负载均衡器、RDS、Lambda、ECS 等网卡）及其公网地址；默认每 6 小时，结果见控制台“公网暴露”页 | 开启 |
| CloudTrail 活动检测 | EventBridge 实时规则匹配 CloudTrail 管理事件（下表） | 开启 |
| GuardDuty 威胁检测 | GuardDuty 发现经 Security Hub CSPM 汇聚：凭证外泄与异常 API 调用、EC2 挖矿 / 后门 / 恶意通信、S3 异常访问、EKS / RDS / Lambda 威胁、攻击序列。区域内没有 detector 时由栈开启（默认功能）；已有 detector 不修改 | 开启 |

### CloudTrail 检测规则

| 规则 | 匹配条件 | 默认标签 |
|---|---|---|
| 根用户使用（`ct:root_usage`） | userIdentity.type = Root（排除 AWS 服务调用） | 高 |
| 根用户创建访问密钥（`ct:root_access_key`） | iam:CreateAccessKey 且调用者为 Root | 高 |
| 控制台登录未使用 MFA（`ct:console_no_mfa`） | signin:ConsoleLogin 且 additionalEventData.MFAUsed = No | 中 |
| 授予高权限策略（`ct:admin_policy`） | iam:Attach*Policy 附加高权限策略清单中的策略 / Put*Policy 内联 Action "*" + Resource "*" | 高 |
| 创建 IAM 访问密钥（`ct:access_key_create`） | iam:CreateAccessKey | 中 |
| 创建 IAM 用户 / 登录密码（`ct:user_create`） | iam:CreateUser / CreateLoginProfile | 低 |
| 修改角色信任策略（`ct:trust_change`） | iam:UpdateAssumeRolePolicy | 中 |
| 停用 / 删除 MFA 设备（`ct:mfa_removed`） | iam:DeactivateMFADevice / DeleteVirtualMFADevice | 中 |
| Identity Center 分配高权限权限集（`ct:sso_admin_assign`） | sso:CreateAccountAssignment 且权限集附加了高权限策略 | 高 |
| IAM 用户批量创建（疑似凭证泄漏）（`ct:bulk_user_create`） | 同一 IAM 用户在 N 分钟内调用 iam:CreateUser 超过 M 次（默认 5 分钟内 > 10 次；DynamoDB 滑动窗口计数） | 高 |
| CloudTrail 被停用 / 删除 / 篡改（`ct:trail_tamper`） | cloudtrail:StopLogging / DeleteTrail / UpdateTrail / PutEventSelectors | 高 |
| 安全服务被关闭（`ct:detector_disable`） | guardduty:DeleteDetector / securityhub:DisableSecurityHub / config:StopConfigurationRecorder / access-analyzer:DeleteAnalyzer | 高 |
| 安全组对 0.0.0.0/0 开放（`ct:sg_open_world` / `ct:sg_open_web`） | ec2:AuthorizeSecurityGroupIngress / ModifySecurityGroupRules 新增来源 0.0.0.0/0 或 ::/0 的入站规则；全部端口或管理 / 数据库端口为高，仅 80 / 443 等为低 | 高 / 低 |

### 标签规则（全部）

| 来源 | 规则 | 规则 ID | 默认标签 | 默认告警时机 |
|---|---|---|---|---|
| CloudTrail 规则 | 根用户使用 | `ct:root_usage` | 高 | 立即告警 |
| CloudTrail 规则 | 根用户创建访问密钥 | `ct:root_access_key` | 高 | 立即告警 |
| CloudTrail 规则 | 授予高权限策略（管理员 / Bedrock 全权限 / 内联 *:*） | `ct:admin_policy` | 高 | 立即告警 |
| CloudTrail 规则 | Identity Center 分配高权限权限集 | `ct:sso_admin_assign` | 高 | 立即告警 |
| CloudTrail 规则 | IAM 用户批量创建（疑似凭证泄漏） | `ct:bulk_user_create` | 高 | 立即告警 |
| CloudTrail 规则 | 人工报告疑似凭证泄漏 | `leak:reported` | 高 | 立即告警 |
| CloudTrail 规则 | CloudTrail 被停用 / 删除 / 篡改 | `ct:trail_tamper` | 高 | 立即告警 |
| CloudTrail 规则 | 安全服务被关闭 | `ct:detector_disable` | 高 | 立即告警 |
| CloudTrail 规则 | 停用 / 删除 MFA 设备 | `ct:mfa_removed` | 中 | 立即告警 |
| CloudTrail 规则 | 控制台登录未使用 MFA | `ct:console_no_mfa` | 中 | 立即告警 |
| CloudTrail 规则 | 修改角色信任策略 | `ct:trust_change` | 中 | 立即告警 |
| CloudTrail 规则 | 创建 IAM 访问密钥 | `ct:access_key_create` | 中 | 立即告警 |
| CloudTrail 规则 | 创建 IAM 用户 / 登录密码 | `ct:user_create` | 低 | 日报汇总 |
| CloudTrail 规则 | 安全组对公网开放：全部端口 / 管理或数据库端口（SSH、RDP、MySQL 等） | `ct:sg_open_world` | 高 | 立即告警 |
| CloudTrail 规则 | 安全组对公网开放：仅 80 / 443 或其他端口 | `ct:sg_open_web` | 低 | 日报汇总 |
| 公网暴露扫描 | 全部端口 / 管理或数据库端口对公网开放，且有带公网地址的资源在用 | `exposure:sensitive` | 高 | 立即告警 |
| 公网暴露扫描 | 其他端口对公网开放且有资源在用（或敏感端口开放但资源无公网地址） | `exposure:open` | 中 | 日报汇总 |
| 公网暴露扫描 | 仅 80 / 443 对公网开放且有资源在用 | `exposure:web` | 低 | 日报汇总 |
| IAM 高权限扫描 | 附加 AdministratorAccess 或内联 *:* | `iam:admin` | 高 | 立即告警 |
| IAM 高权限扫描 | 附加清单中其他高权限策略（如 Bedrock 全权限） | `iam:other` | 中 | 立即告警 |
| Identity Center 扫描 | 权限集含管理员权限 | `idc:admin` | 高 | 立即告警 |
| Identity Center 扫描 | 权限集含其他高权限策略（如 Bedrock 全权限） | `idc:other` | 中 | 立即告警 |
| Access Analyzer | 外部访问：公开（任何人） | `aa:public` | 高 | 立即告警 |
| Access Analyzer | 外部访问：跨账号 | `aa:cross_account` | 中 | 立即告警 |
| Access Analyzer | 未使用的角色 / 权限 / 凭证 | `aa:unused` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.1 策略不含完全管理员权限 *:* | `cspm:IAM_1` | 高 | 立即告警 |
| IAM.x 控制项 | IAM.2 用户不直接附加策略 | `cspm:IAM_2` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.3 访问密钥 90 天内轮换 | `cspm:IAM_3` | 中 | 立即告警 |
| IAM.x 控制项 | IAM.4 根用户无访问密钥 | `cspm:IAM_4` | 高 | 立即告警 |
| IAM.x 控制项 | IAM.5 有控制台密码的用户启用 MFA | `cspm:IAM_5` | 中 | 立即告警 |
| IAM.x 控制项 | IAM.6 根用户启用硬件 MFA | `cspm:IAM_6` | 高 | 立即告警 |
| IAM.x 控制项 | IAM.7 密码策略强度 | `cspm:IAM_7` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.8 移除 90 天未使用凭证 | `cspm:IAM_8` | 中 | 立即告警 |
| IAM.x 控制项 | IAM.9 根用户启用 MFA | `cspm:IAM_9` | 高 | 立即告警 |
| IAM.x 控制项 | IAM.10 密码策略强度（PCI） | `cspm:IAM_10` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.11 密码含大写字母 | `cspm:IAM_11` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.12 密码含小写字母 | `cspm:IAM_12` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.13 密码含符号 | `cspm:IAM_13` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.14 密码含数字 | `cspm:IAM_14` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.15 密码最短 14 位 | `cspm:IAM_15` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.16 禁止重复使用密码 | `cspm:IAM_16` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.17 密码 90 天内过期 | `cspm:IAM_17` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.18 已创建支持角色 | `cspm:IAM_18` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.19 所有 IAM 用户启用 MFA | `cspm:IAM_19` | 中 | 立即告警 |
| IAM.x 控制项 | IAM.21 客户托管策略不含服务通配符 | `cspm:IAM_21` | 高 | 立即告警 |
| IAM.x 控制项 | IAM.22 移除 45 天未使用凭证 | `cspm:IAM_22` | 中 | 立即告警 |
| IAM.x 控制项 | IAM.23 Access Analyzer 分析器已打标签 | `cspm:IAM_23` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.24 IAM 角色已打标签 | `cspm:IAM_24` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.25 IAM 用户已打标签 | `cspm:IAM_25` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.26 移除已过期的 IAM 证书 | `cspm:IAM_26` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.27 不附加 AWSCloudShellFullAccess | `cspm:IAM_27` | 低 | 日报汇总 |
| IAM.x 控制项 | IAM.28 已启用外部访问分析器 | `cspm:IAM_28` | 中 | 立即告警 |
| IAM.x 控制项 | 其他 IAM.x 控制项 | `cspm:default` | 低 | 日报汇总 |
| GuardDuty | GuardDuty 严重（Critical，严重度 9.0–10.0，如攻击序列） | `gd:critical` | 高 | 立即告警 |
| GuardDuty | GuardDuty 高（High，7.0–8.9） | `gd:high` | 高 | 立即告警 |
| GuardDuty | GuardDuty 中（Medium，4.0–6.9） | `gd:medium` | 中 | 立即告警 |
| GuardDuty | GuardDuty 低（Low，1.0–3.9） | `gd:low` | 低 | 日报汇总 |

### Runbook

| Runbook | 来源 | 作用 | 参数 | 回滚 | 复测 | 状态 |
|---|---|---|---|---|---|---|
| `SecLoop-DetachAdminPolicy` | 本方案 | 从 IAM 用户 / 角色 / 组上解除发现中的托管策略（如 AdministratorAccess）。内联策略不处理（降级为通知）。 | PrincipalType、PrincipalName、PolicyArn（取自发现） | SecLoop-ReattachPolicy | 重新检查该身份的附加策略 | 已部署 |
| `SecLoop-DisableAccessKey` | 本方案 | 把 IAM 用户的访问密钥设为 Inactive（可恢复，不删除）。 | UserName、AccessKeyId（取自发现） | SecLoop-EnableAccessKey | 密钥状态为 Inactive | 已部署 |
| `SecLoop-RestoreCloudTrail` | 本方案 | 对被停用的 CloudTrail trail 重新执行 StartLogging。 | TrailName（取自发现） | — | trail IsLogging = true | 已部署 |
| `AWSSupport-ContainIAMPrincipal` | AWS 托管 | 隔离 IAM 用户 / 角色：禁用访问密钥、移除控制台登录、附加拒绝策略并打标签；执行前把原配置备份到 S3，可用 Action=Restore 恢复。可能中断依赖该身份的应用。 | PrincipalType、PrincipalName、Action=Contain、DryRun、备份桶 | AWSSupport-ContainIAMPrincipal（Action=Restore） | 访问密钥已禁用、控制台登录已移除、已附加拒绝策略 | 已部署 |
| `SecLoop-IsolateEC2Instance` | 本方案 | 隔离 EC2 实例：每个网卡的安全组换成不放行任何流量的 `secloop-isolation`（原安全组记在网卡标签上），并为每个 EBS 卷打快照留证（快照失败只记录、不影响隔离）。已建立的连接可能持续到断开；实例不停机。 | InstanceId（取自 GuardDuty 发现）、Snapshot | SecLoop-RestoreEC2SecurityGroups | 实例各网卡只剩 secloop-isolation 安全组 | 已部署 |
| `SecLoop-RestoreEC2SecurityGroups` | 本方案 | 回滚：按网卡标签恢复原安全组，移除隔离标签；快照保留。 | InstanceId | — | 各网卡恢复原安全组 | 已部署 |
| `SecLoop-RestoreTrustPolicy` | 本方案（规划中） | 把角色信任策略恢复到变更前的版本。 | RoleName、上一版本信任策略 | — | Access Analyzer 发现变为 RESOLVED | 未部署（规划中） |
| `SecLoop-ApplyRecommendedPolicy` | 本方案（规划中） | 按 Access Analyzer 未使用访问建议收紧策略。 | 发现 ID | SecLoop-RestorePolicyVersion | Access Analyzer 发现变为 RESOLVED | 未部署（规划中） |
| `SecLoop-RemoveAccountAssignment` | 本方案（规划中） | 删除 Identity Center 中高权限权限集的账号分配。 | InstanceArn、PermissionSetArn、PrincipalId | SecLoop-RecreateAccountAssignment | 下次 Identity Center 扫描无该分配 | 未部署（规划中） |
| `SecLoop-ReenableSecurityService` | 本方案（规划中） | 重新开启被关闭的安全服务（GuardDuty / Security Hub 等）。 | 服务名 | — | 服务状态恢复 ENABLED | 未部署（规划中） |

### 处置剧本（默认）

| 发现 | 执行方式 | Runbook |
|---|---|---|
| 根用户使用、根用户创建访问密钥 | 仅通知 | — |
| 授予高权限策略（管理员 / Bedrock 全权限 / 内联 *:*） | 需审批 | `SecLoop-DetachAdminPolicy` |
| 创建 IAM 访问密钥、IAM.3 访问密钥 90 天内轮换、IAM.22 移除 45 天未使用凭证 | 需审批 | `SecLoop-DisableAccessKey` |
| IAM 用户批量创建（疑似凭证泄漏）、人工报告疑似凭证泄漏 | 需审批 | `AWSSupport-ContainIAMPrincipal` |
| 停用 / 删除 MFA 设备、控制台登录未使用 MFA | 需审批 | `AWSSupport-ContainIAMPrincipal` |
| IAM.5 有控制台密码的用户启用 MFA | 仅通知 | — |
| 修改角色信任策略、外部访问：公开（任何人）、外部访问：跨账号 | 需审批 | `SecLoop-RestoreTrustPolicy` |
| 未使用的角色 / 权限 / 凭证 | 需审批 | `SecLoop-ApplyRecommendedPolicy` |
| 附加 AdministratorAccess 或内联 *:*、附加清单中其他高权限策略（如 Bedrock 全权限） | 需审批 | `SecLoop-DetachAdminPolicy` |
| Identity Center 分配高权限权限集、权限集含管理员权限、权限集含其他高权限策略（如 Bedrock 全权限） | 仅通知 | `SecLoop-RemoveAccountAssignment` |
| CloudTrail 被停用 / 删除 / 篡改 | 自动执行 | `SecLoop-RestoreCloudTrail` |
| 安全服务被关闭 | 自动执行 | `SecLoop-ReenableSecurityService` |
| GuardDuty：IAM 用户 / 角色相关（按发现类型判断，如凭证外泄、异常行为） | 需审批 | `AWSSupport-ContainIAMPrincipal`（根用户、服务关联角色降级为通知） |
| GuardDuty：EC2 相关（挖矿、后门、木马、恶意通信、运行时可疑命令） | 需审批 | `SecLoop-IsolateEC2Instance` |
| GuardDuty：其他（S3、EKS、RDS、Lambda 等） | 仅通知 | — |
| 安全组对公网开放（CloudTrail 规则与公网暴露扫描） | 仅通知（告警中附查看 / 撤销规则的命令；是否保留由人判断，如对公网的负载均衡器需要 443） | — |

运行时配置的完整字段见 `console/model.js` 的 `defaults()`；CLI 版配置方法见 [docs/配置命令手册.md](docs/配置命令手册.md)。

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
