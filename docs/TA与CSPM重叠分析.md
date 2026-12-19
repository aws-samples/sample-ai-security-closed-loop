# Trusted Advisor 与 Security Hub CSPM 重叠分析

| 项 | 内容 |
|---|---|
| 日期 | 2026-12-02 |
| TA 依据 | Trusted Advisor 安全支柱的检查项（`trustedadvisor` API 的 list-checks / list-recommendations） |
| CSPM 依据 | `aws securityhub list-security-control-definitions` 返回的控制项定义，控制项 ID 与标题已逐一核对 |
| 数据来源 | 对照表与 `console/model.js` 的 `TA_CHECKS` 一致 |

## 1. 结论

| 类别 | 数量 | 含义 |
|---|---|---|
| CSPM 完全覆盖 | 11 | 开启 Config + CSPM 后，这些 TA 检查重复 |
| 部分覆盖 | 5 | CSPM 有相近控制项，但 TA 多看了一些内容（如证书即将过期、ACL 授权） |
| TA 独有 | 8 | CSPM 没有对应控制项 |

**重叠集中在身份、日志与网络**：根用户访问密钥 / MFA、密码策略、访问密钥轮换、CloudTrail 管理事件、Access Analyzer、安全组公网端口、Lambda 运行时、ALB 目标组加密、EBS / RDS 公开快照。

**设计决定：面向已有 Trusted Advisor 权限（Business 及以上支持计划）的账号，重叠项使用 TA。**
- TA 的 24 项检查全部导入；
- CSPM 中与 TA **完全覆盖**的控制项禁用（《配置命令手册》§1.7 列出清单），避免重复；
- **部分覆盖**的 CSPM 控制项保留（它们覆盖了 TA 不检查的内容），在研判去重阶段按资源合并。

两者对比（没有 TA 权限的账号应保留 CSPM）：

| 维度 | CSPM（需 Config） | Trusted Advisor |
|---|---|---|
| 覆盖面 | 安全相关控制项数百个（FSBP / CIS） | 安全支柱约 20 余项 |
| 时效 | 变更触发型控制项随 Config 记录即时评估；周期型 12–24 小时 | 按检查刷新周期 |
| 进入 Security Hub | 原生 | 需采集器转 ASFF，部分检查缺资源 ARN，需补全 |
| 前置条件 | Config 记录（有费用） | Business 及以上支持计划 |
| 工作流 | 原生支持状态、抑制、自动化规则 | 依赖采集器维护状态 |

降低 Config 成本：只记录相关资源类型（IAM、EC2 安全组、S3、Lambda、ELB、CloudTrail 等），或对变化少的类型使用每日记录。

**不建议只用 TA 的原因**：只用 TA 时覆盖面窄（没有 KMS、Secrets Manager、S3 加密等），而且客户必须有 Business 及以上支持计划；我们的方案面向的客户账号未必满足。

## 2. 控制台中的实现（重叠项处理）

Trusted Advisor 来源参数“重叠项处理”，默认 **TA 优先**：全部导入 TA 检查，并列出需禁用的 CSPM 控制项。其他可选：CSPM 优先、只导入 TA 独有项、全部导入（不禁用，会重复）。

## 3. 对首期的影响

首期场景（身份与访问管理 + CloudTrail 活动检测）**不需要 TA**：信号来自 CloudTrail 检测规则、Access Analyzer、IAM / Identity Center 扫描与 IAM.x 控制项。TA 采集器放到后续版本。

## 4. 对照表

| 领域 | TA 检查 | 对应 CSPM 控制项 | 重叠 | 说明 |
|---|---|---|---|---|
| 日志 | AWS CloudTrail Management Events Logging | CloudTrail.1, CloudTrail.3 | 完全覆盖 |  |
| 身份 | IAM Access Analyzer - external access | IAM.28 | 完全覆盖 |  |
| 网络 | Security Groups - Specific Ports Unrestricted / Unrestricted Access | EC2.13, EC2.14, EC2.18, EC2.19, EC2.53, EC2.54 | 完全覆盖 |  |
| 身份 | IAM Access Key Rotation | IAM.3 | 完全覆盖 | 阈值不同：IAM.3 为 90 天 |
| 身份 | Root User Access Key | IAM.4 | 完全覆盖 |  |
| 身份 | MFA on Root Account | IAM.9, IAM.6 | 完全覆盖 |  |
| 身份 | IAM Password Policy | IAM.7, IAM.10–IAM.17 | 完全覆盖 |  |
| 计算 | AWS Lambda Functions Using Deprecated Runtimes | Lambda.2 | 完全覆盖 |  |
| 网络 | ALB Target Groups encrypted protocol | ELB.22, ELB.21 | 完全覆盖 |  |
| 数据 | Amazon EBS Public Snapshots | EC2.1 | 完全覆盖 |  |
| 数据 | Amazon RDS Public Snapshots | RDS.1 | 完全覆盖 |  |
| 数据 | Amazon S3 Bucket Permissions | S3.1, S3.2, S3.3, S3.8 | 部分覆盖 | TA 还检查 ACL 授权；外部访问另由 Access Analyzer 覆盖 |
| 网络 | ELB Listener Security | ELB.3, ELB.8, ELB.17, ELB.18 | 部分覆盖 |  |
| 网络 | CloudFront SSL Certificate on the Origin Server | CloudFront.9, CloudFront.10 | 部分覆盖 | TA 检查源站证书有效期 / 有效性 |
| 网络 | CloudFront Custom SSL Certificates in the IAM Certificate Store | IAM.26 | 部分覆盖 | IAM.26 只看已过期，TA 还提示即将过期 |
| 网络 | Amazon RDS Security Group Access Risk | RDS.2, EC2.18, EC2.19 | 部分覆盖 |  |
| 网络 | Application Load Balancer security group | — | TA 独有 | ALB 安全组放行了监听器未使用的端口 |
| 网络 | Classic Load Balancer Security Groups | — | TA 独有 |  |
| 身份 | IAM SAML 2.0 Identity Provider | — | TA 独有 | 判断是否使用集中身份（SAML IdP 或 Identity Center）；与 Identity Center 扫描不重复，见 §6 |
| 数据 | Amazon EFS clients not using data-in-transit encryption | — | TA 独有 | EFS.* 控制项只覆盖静态加密与备份 |
| DNS | Amazon Route 53 MX Resource Record Sets and Sender Policy Framework | — | TA 独有 |  |
| DNS | Amazon Route 53 mismatching CNAME records pointing directly to S3 buckets | — | TA 独有 | 子域名接管风险 |
| 计算 | Amazon EC2 instances with Ubuntu LTS end of standard support | — | TA 独有 |  |
| 身份 | Exposed Access Keys | — | TA 独有 | 检测公开代码库中泄露的访问密钥；需确认在目标账号中可用 |


## 5. 开发采集器还需要的数据

TA 采集器需要用 `list-recommendations` 与 `list-recommendation-resources` 的原始字段（如资源的 `awsResourceId`、`arn`、`metadata`）补全资源 ID / ARN；部分检查不返回资源 ARN，需要按检查类型用对应服务的 API 查回。

## 6. 与本方案其他来源的重叠

| TA 检查 | 本方案来源 | 关系 | 处理 |
|---|---|---|---|
| IAM SAML 2.0 Identity Provider | Identity Center 扫描 | 不重复：TA 判断“有没有使用集中身份”；扫描器检查 Identity Center 内部“权限集与账号分配是否安全” | 两者都保留；扫描器在未启用 Identity Center 时跳过，不产生“未启用”类发现，避免与 TA 重复 |
| IAM Access Analyzer - external access | Access Analyzer 外部访问 | 不重复：TA 判断“分析器是否启用”；Access Analyzer 本身产生具体的外部访问发现 | 两者都保留；分析器未启用同时是前置条件 |
| AWS CloudTrail Management Events Logging | CloudTrail 活动检测 | 不重复：TA 判断“trail 是否记录”；检测规则分析具体事件 | 两者都保留；trail 同时是前置条件 |

方案内部的重叠：CloudTrail 规则“Identity Center 分配高权限权限集”（实时）与 Identity Center 扫描（定时）会发现同一个账号分配，研判阶段按资源（实例 + 权限集 + 账号 + 主体）合并为一个事件。
