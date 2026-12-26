// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
/* AI 安全闭环 · 配置模型（catalogs、默认值、成本估算、定级、校验）
 * 浏览器控制台（console.html）使用；每个配置项在《配置命令手册》中有对应命令。
 * 所有函数只读传入的 cfg，不访问全局状态。 */
(function (root) {
"use strict";
/* ------------------------------------------------------------------ 常量 */
const PRICES = {
  cspm_t1:      {g:"ingest", label:"CSPM 安全检查 前 10 万次/账号区域", unit:"$/次", v:0.001},
  cspm_t2:      {g:"ingest", label:"CSPM 安全检查 10–50 万次", unit:"$/次", v:0.0008},
  cspm_t3:      {g:"ingest", label:"CSPM 安全检查 50 万次以上", unit:"$/次", v:0.0005},
  sh_ingest:    {g:"ingest", label:"发现导入事件（超出免费 1 万/账号区域后）", unit:"$/事件", v:0.00003},
  config_ci:    {g:"ingest", label:"Config 配置项记录", unit:"$/CI", v:0.003},
  config_eval:  {g:"ingest", label:"Config 规则 / 合规包评估", unit:"$/次", v:0.001},
  aa_unused:    {g:"ingest", label:"Access Analyzer 未使用访问", unit:"$/角色或用户/月", v:0.20},
  gd_mgmt:      {g:"ingest", label:"GuardDuty CloudTrail 管理事件", unit:"$/百万事件", v:4.00},
  gd_flow:      {g:"ingest", label:"GuardDuty VPC Flow / DNS 日志", unit:"$/GB", v:1.00},
  gd_s3:        {g:"ingest", label:"GuardDuty S3 保护（数据事件）", unit:"$/百万事件", v:0.80},
  gd_runtime:   {g:"ingest", label:"GuardDuty 运行时监控", unit:"$/vCPU/月", v:1.50},
  insp_ec2:     {g:"ingest", label:"Inspector EC2 扫描", unit:"$/实例/月", v:1.258},
  insp_ecr:     {g:"ingest", label:"Inspector ECR 首次扫描", unit:"$/镜像", v:0.09},
  insp_lambda:  {g:"ingest", label:"Inspector Lambda 标准扫描", unit:"$/函数/月", v:0.30},
  ct_lake:      {g:"ingest", label:"CloudTrail Lake 摄取", unit:"$/GB", v:2.50},
  fms:          {g:"ingest", label:"Firewall Manager 策略", unit:"$/策略/区域/月", v:100},
  cwl:          {g:"ingest", label:"CloudWatch Logs 摄取（WAF/NFW 日志）", unit:"$/GB", v:0.50},
  macie_bucket: {g:"ingest", label:"Macie 桶评估", unit:"$/桶/月", v:0.10},
  macie_auto:   {g:"ingest", label:"Macie 自动发现（对象监控）", unit:"$/10 万对象/月", v:0.01},
  macie_sdd:    {g:"ingest", label:"Macie 敏感数据检查", unit:"$/GB", v:1.00},
  collector:    {g:"ingest", label:"采集 Lambda（每个采集器估算）", unit:"$/账号/月", v:0.20},
  agent_hour:   {g:"analysis", label:"DevOps Agent 调查（单价待确认，请按官网填写）", unit:"$/调查小时", v:0},
  detective:    {g:"analysis", label:"Detective 数据摄取", unit:"$/GB", v:2.00},
  sec_lake:     {g:"analysis", label:"Security Lake 摄取与规范化", unit:"$/GB", v:0.75},
  athena:       {g:"analysis", label:"Athena / CloudTrail Lake 查询扫描", unit:"$/TB", v:5.00},
  sfn:          {g:"analysis", label:"Step Functions 标准工作流", unit:"$/千次状态转换", v:0.025},
  s3_std:       {g:"audit", label:"S3 标准存储", unit:"$/GB/月", v:0.023},
  s3_ia:        {g:"audit", label:"S3 标准-IA", unit:"$/GB/月", v:0.0125},
  s3_glacier:   {g:"audit", label:"S3 Glacier Flexible Retrieval", unit:"$/GB/月", v:0.0036},
  s3_put:       {g:"audit", label:"S3 PUT 请求", unit:"$/千次", v:0.005},
};

const SIZING = [
  ["accounts","账号数",20],["regions","启用区域数",2],
  ["ec2","EC2 实例（组织合计）",200],["vcpu","运行时监控 vCPU（组织合计）",800],
  ["ecr","ECR 新镜像/月（组织合计）",300],["lambda","Lambda 函数（组织合计）",300],
  ["iam","IAM 用户+角色（每账号）",150],["buckets","S3 桶（每账号）",50],
  ["sg","安全组（每账号区域）",100],["kms","KMS 密钥+密钥+证书（每账号区域）",60],
  ["evals","每资源平均控制项评估次数/月",10],["otherChecks","其他 CSPM 控制项检查/月（每账号区域）",1500],
  ["ctM","CloudTrail 管理事件 百万/月（每账号区域）",5],["flowGB","VPC Flow+DNS GB/月（每账号区域）",50],
  ["s3evM","S3 数据事件 百万/月（每账号区域）",20],["ci","Config 配置项/月（每账号区域）",3000],
  ["cpEval","合规包评估次数/月（每账号区域）",5000],["macieObj","Macie 监控对象 ×10 万（每账号）",50],
  ["macieGB","Macie 敏感数据检查 GB/月（组织合计）",100],["wafGB","WAF 日志 GB/月（每账号区域）",20],
  ["nfwGB","NFW 告警日志 GB/月（每账号区域）",5],["fmsPol","FMS 策略数（每区域）",3],
  ["ctLakeGB","CloudTrail Lake GB/月（每账号）",10],["customFindings","自定义发现导入/月（每账号区域）",2000],
];

const TA_IMPORT_MODES = [["ta_first","TA 优先：全部导入，完全重叠的 CSPM 控制项禁用（默认）"],["auto","CSPM 优先：CSPM 已启用时只导入 TA 独有与部分覆盖项"],["tonly","只导入 TA 独有项"],["all","全部导入（不禁用 CSPM，会重复）"]];
/* kind: native | custom | free ; cspm: 计入 CSPM 检查分层计价 */
const SOURCES = [
  {id:"config",      L:0, kind:"native", on:true,  name:"Config 记录（CSPM 控制项前提）", desc:"不开启则 CSPM 控制项无法评估", q:s=>s.ci*s.accounts*s.regions, qu:"CI/月", p:"config_ci"},
  {id:"cspm_iam",     L:1, kind:"native", on:true,  cspm:true, name:"IAM 控制项 IAM.1–28", desc:"凭证轮换、MFA、未使用凭证、策略过宽、密码策略", checks:s=>s.iam*6*s.evals/s.regions},
  {id:"aa_ext",       L:1, kind:"free",   on:true,  name:"Access Analyzer 外部访问", desc:"跨账号/公开访问的资源与角色", q:s=>0, qu:"-", p:null},
  {id:"aa_unused", params:[["unusedAccessAge","未使用天数阈值","number",90]],    L:1, kind:"native", on:true,  name:"Access Analyzer 未使用访问", desc:"未使用角色、权限、凭证（含 AWSReservedSSO_*）", q:s=>s.iam*s.accounts, qu:"角色+用户", p:"aa_unused"},
  {id:"idc_scan", batch:true, params:[["interval","扫描间隔","select","24h",[["1h","每小时"],["6h","每 6 小时"],["24h","每天"]]]],     L:1, kind:"custom", on:true,  name:"Identity Center 高权限分配扫描", desc:"哪些用户 / 组被分配了包含高权限策略的权限集（按权限集实际附加的策略判断）", q:s=>1, qu:"采集器", p:"collector", per:"accounts", custom:true},
  {id:"exposure_scan", batch:true, params:[["interval","扫描间隔","select","6h",[["1h","每小时"],["6h","每 6 小时"],["24h","每天"]]]], L:1, kind:"custom", on:true, name:"公网暴露扫描（安全组 0.0.0.0/0）", desc:"哪些安全组允许来自 0.0.0.0/0 或 ::/0 的入站、开放了哪些端口、被哪些资源（EC2、负载均衡器、RDS、Lambda 等网卡）使用、是否有公网地址；结果见“公网暴露”页", q:s=>1, qu:"采集器", p:"collector", per:"accounts", custom:true},
  {id:"iam_scan", batch:true, params:[["interval","扫描间隔","select","24h",[["6h","每 6 小时"],["24h","每天"]]]],    L:1, kind:"custom", on:true, name:"IAM 高权限扫描", desc:"IAM 用户 / 角色 / 组附加了高权限策略（含经组继承、内联 *:*）；单账号，多账号需各账号只读角色", q:s=>1, qu:"采集器", p:"collector", per:"accounts", custom:true},
  {id:"gd", params:[["publishingFrequency","新 detector 的发现推送频率","select","FIFTEEN_MINUTES",[["FIFTEEN_MINUTES","15 分钟（推荐）"],["ONE_HOUR","1 小时"],["SIX_HOURS","6 小时"]]]], L:1, threat:true, kind:"native", on:true, name:"GuardDuty 威胁检测", desc:"GuardDuty 发现经 Security Hub CSPM 汇聚：凭证外泄与异常 API 调用、EC2 挖矿 / 后门 / 恶意通信、S3 异常访问、EKS / RDS / Lambda 威胁、多阶段攻击序列。区域内没有 detector 时由栈开启（默认功能）；已有 detector 不修改", q:s=>s.ctEvM*s.accounts*s.regions, qu:"M 事件", p:"gd_mgmt"},
  {id:"gd_s3",       L:2, kind:"native", on:false,  name:"GuardDuty S3 保护", desc:"S3 数据事件异常访问", q:s=>s.s3evM*s.accounts*s.regions, qu:"M 事件", p:"gd_s3"},
  {id:"gd_rt",       L:2, kind:"native", on:false, name:"GuardDuty 运行时监控", desc:"EC2 / EKS / ECS 运行时威胁", q:s=>s.vcpu, qu:"vCPU", p:"gd_runtime"},
  {id:"insp_ec2", params:[["minSeverity","导入最低严重度","select","HIGH",[["CRITICAL","CRITICAL"],["HIGH","HIGH"],["MEDIUM","MEDIUM"]]]],     L:2, kind:"native", on:false,  name:"Inspector EC2", desc:"漏洞 + 网络可达性（端口公网暴露）", q:s=>s.ec2, qu:"实例", p:"insp_ec2"},
  {id:"insp_ecr",    L:2, kind:"native", on:false, name:"Inspector ECR", desc:"容器镜像漏洞", q:s=>s.ecr, qu:"镜像", p:"insp_ecr"},
  {id:"insp_lambda", L:2, kind:"native", on:false, name:"Inspector Lambda", desc:"函数依赖漏洞", q:s=>s.lambda, qu:"函数", p:"insp_lambda"},
  {id:"ct_detect", batch:true, params:[["realtime","实时规则（EventBridge，秒级）","bool",true],["aggregate","聚合规则（CloudTrail Lake 定时查询）","bool",true],["aggInterval","聚合规则执行间隔","select","15m",[["5m","每 5 分钟"],["15m","每 15 分钟"],["1h","每小时"]]],["allowedRegions","允许使用的区域（逗号分隔）","text","us-east-1"],["bulkUserThreshold","批量创建用户：阈值（次数，超过即告警）","number",10],["bulkUserWindowMin","批量创建用户：时间窗口（分钟）","number",5]],    L:2, kind:"custom", on:true,  name:"CloudTrail 活动检测（Lake + 规则）", desc:"根用户使用、异常 API；同时作为研判证据库", q:s=>s.ctLakeGB*s.accounts, qu:"GB", p:"ct_lake", custom:true},
  {id:"cspm_ec2",    L:3, kind:"native", on:false,  cspm:true, name:"EC2 / 安全组控制项", desc:"EC2.2/13/14/18/19 等：端口对 0.0.0.0/0 开放", checks:s=>s.sg*5*s.evals},
  {id:"cspm_other",  L:3, kind:"native", on:false,  cspm:true, name:"CloudTrail / WAF / NFW / SSM 控制项", desc:"配置合规", checks:s=>s.otherChecks},
  {id:"fms",         L:3, kind:"native", on:false, name:"Firewall Manager", desc:"WAF / SG / Shield 策略合规", q:s=>s.fmsPol*s.regions, qu:"策略×区域", p:"fms"},
  {id:"ssm_patch",   L:3, kind:"free",   on:false,  name:"SSM Patch Manager", desc:"补丁合规发现", q:s=>0, qu:"-", p:null},
  {id:"waf_logs",    L:3, kind:"custom", on:false, name:"WAF 日志 → 发现", desc:"拦截 / 攻击流量模式", q:s=>s.wafGB*s.accounts*s.regions, qu:"GB", p:"cwl", custom:true},
  {id:"shield",      L:3, kind:"custom", on:false, name:"Shield Advanced DDoS 事件", desc:"DDoSDetected 告警 → Lambda；需已订阅 Shield Advanced（订阅费未计入）", q:s=>1, qu:"采集器", p:"collector", per:"accounts", custom:true},
  {id:"nfw_alerts",  L:3, kind:"custom", on:false, name:"Network Firewall 告警", desc:"Suricata 告警日志 → 发现", q:s=>s.nfwGB*s.accounts*s.regions, qu:"GB", p:"cwl", custom:true},
  {id:"cspm_s3",     L:4, kind:"native", on:false,  cspm:true, name:"S3 控制项", desc:"S3.1/2/3/8/19：公开访问、BPA", checks:s=>s.buckets*8*s.evals/s.regions},
  {id:"cspm_kms",    L:4, kind:"native", on:false,  cspm:true, name:"KMS / Secrets Manager / ACM 控制项", desc:"轮换、计划删除、证书到期", checks:s=>s.kms*3*s.evals},
  {id:"macie", params:[["autoDiscovery","自动敏感数据发现","bool",true]],        L:4, kind:"native", on:false,  name:"Macie 桶评估 + 自动发现", desc:"S3 敏感数据、公开桶", q:s=>({a:s.buckets*s.accounts,b:s.macieObj*s.accounts}), qu:"桶 / ×10 万对象", p:["macie_bucket","macie_auto"]},
  {id:"macie_sdd",   L:4, kind:"native", on:false, name:"Macie 敏感数据深度检查", desc:"按 GB 扫描对象内容", q:s=>s.macieGB, qu:"GB", p:"macie_sdd"},
  {id:"conf_pack",   L:5, kind:"native", on:false,  name:"Config 合规包", desc:"自定义 / 行业合规规则", q:s=>s.cpEval*s.accounts*s.regions, qu:"评估", p:"config_eval"},
  {id:"ta", params:[["refresh","采集间隔","select","24h",[["6h","每 6 小时"],["24h","每天"]]],["importMode","重叠项处理（与 CSPM 去重）","select","ta_first",TA_IMPORT_MODES]],           L:5, kind:"custom", on:false,  name:"Trusted Advisor 采集 + ID/ARN 补全", desc:"仅 TA 自身检查，剔除与 CSPM 重复项；需 Business 及以上支持计划", q:s=>1, qu:"采集器", p:"collector", per:"accounts", custom:true},
];

const EVIDENCE = [
  ["ct_lake","CloudTrail Lake（身份/资源 API 活动）","trigger",24],
  ["detective","Detective（实体画像、发现组）","trigger",168],
  ["flow","Security Lake / Athena：VPC Flow Logs","trigger",24],
  ["s3data","Security Lake / Athena：S3 数据事件","trigger",168],
  ["waf","Security Lake / Athena：WAF / DNS 日志","trigger",24],
  ["config_rel","Config 资源关系","trigger",0],
  ["aa_detail","Access Analyzer 策略详情","trigger",0],
  ["credreport","IAM 凭证报告快照","4h",0],
  ["tags","资源标签 / 账号 OU 缓存","24h",0],
  ["gd_related","GuardDuty 同实体发现","trigger",720],
];
const FREQ_OPTS = [["trigger","研判触发时"],["15m","每 15 分钟"],["1h","每小时"],["4h","每 4 小时"],["24h","每天"],["off","不采集"]];

const ROUTES = [
  ["AUTO_ASR","自动修复","自动修复 · ASR 剧本","Automated Security Response on AWS 预置剧本，如关闭 S3 公开、收紧安全组"],
  ["AUTO_SSM","自动修复","自动修复 · SSM Automation","自定义 Runbook，如按 Access Analyzer 建议收敛策略、隔离实例、禁用访问密钥"],
  ["AUTO_CONFIG","自动修复","自动修复 · Config 修复动作","Config 规则关联的修复动作，改回基线"],
  ["SH_RULE","自动修复","Security Hub 自动化规则","更新严重度 / 工作流状态，或按例外抑制"],
  ["APPROVAL_CHAT","人工审批","审批 · 邮件通知 + 命令审批","邮件通知审批人，执行 scripts/approve.sh 批准后执行"],
  ["APPROVAL_TICKET","人工审批","审批 · 变更工单","Jira / ServiceNow 变更单，批准后执行"],
  ["ESCALATE_IR","升级","升级 Security IR","创建 Security Incident Response 案例，可接 AWS 响应团队"],
  ["PAGE_ONCALL","升级","值班呼叫","Systems Manager Incident Manager / PagerDuty"],
  ["DEVOPS_AGENT","AI 调查","DevOps Agent 调查","create-backlog-task 提交到运维 Agent Space（IAM 认证）；只读，给根因与修复方案"],
  ["SECURITY_AGENT_PR","AI 调查","Security Agent 修代码","连接 GitHub / GitLab 生成修复 PR，合并后渗透测试复验"],
  ["REINVESTIGATE","AI 调查","重新研判","补充证据后回到 ② 研判"],
  ["TICKET","通知","仅开工单","Jira / ServiceNow，按 SLA 处理"],
  ["NOTIFY","通知","仅通知","按告警设置发送邮件（SES）"],
  ["DIGEST","通知","日报汇总","不即时通知，进入日报 / 周报"],
  ["ACCEPT_RISK","例外","接受风险（例外）","登记例外，必须设置审批人与到期日；到期自动重新研判"],
  ["DEFER","例外","延后排期","进入 backlog，按 SLA 跟踪"],
  ["NONE","—","（无）",""],
];
const RNAME = Object.fromEntries(ROUTES.map(r => [r[0], r[2]]));

const LAYERS = ["1 身份","2 检测","3 网络","4 数据","5 合规"];
const LEVELS = ["HIGH","MEDIUM","LOW"];          // 规则标签：高 / 中 / 低
const PRIOS = LEVELS;                               // 兼容旧引用
const LABEL_RULES = [
  {id:"ct:root_usage", group:"CloudTrail 规则", name:"根用户使用", def:"HIGH"},
  {id:"ct:root_access_key", group:"CloudTrail 规则", name:"根用户创建访问密钥", def:"HIGH"},
  {id:"ct:admin_policy", group:"CloudTrail 规则", name:"授予高权限策略（管理员 / Bedrock 全权限 / 内联 *:*）", def:"HIGH"},
  {id:"ct:sso_admin_assign", group:"CloudTrail 规则", name:"Identity Center 分配高权限权限集", def:"HIGH"},
  {id:"ct:bulk_user_create", group:"CloudTrail 规则", name:"IAM 用户批量创建（疑似凭证泄漏）", def:"HIGH"},
  {id:"leak:reported", group:"CloudTrail 规则", name:"人工报告疑似凭证泄漏", def:"HIGH"},
  {id:"ct:trail_tamper", group:"CloudTrail 规则", name:"CloudTrail 被停用 / 删除 / 篡改", def:"HIGH"},
  {id:"ct:detector_disable", group:"CloudTrail 规则", name:"安全服务被关闭", def:"HIGH"},
  {id:"ct:mfa_removed", group:"CloudTrail 规则", name:"停用 / 删除 MFA 设备", def:"MEDIUM"},
  {id:"ct:console_no_mfa", group:"CloudTrail 规则", name:"控制台登录未使用 MFA", def:"MEDIUM"},
  {id:"ct:trust_change", group:"CloudTrail 规则", name:"修改角色信任策略", def:"MEDIUM"},
  {id:"ct:access_key_create", group:"CloudTrail 规则", name:"创建 IAM 访问密钥", def:"MEDIUM"},
  {id:"ct:user_create", group:"CloudTrail 规则", name:"创建 IAM 用户 / 登录密码", def:"LOW"},
  {id:"ct:sg_open_world", group:"CloudTrail 规则", name:"安全组对公网开放：全部端口 / 管理或数据库端口（SSH、RDP、MySQL 等）", def:"HIGH"},
  {id:"ct:sg_open_web", group:"CloudTrail 规则", name:"安全组对公网开放：仅 80 / 443 或其他端口", def:"LOW"},
  {id:"exposure:sensitive", group:"公网暴露扫描", name:"全部端口 / 管理或数据库端口对公网开放，且有带公网地址的资源在用", def:"HIGH"},
  {id:"exposure:open", group:"公网暴露扫描", name:"其他端口对公网开放且有资源在用（或敏感端口开放但资源无公网地址）", def:"MEDIUM", digest:true},   // 首次扫描可能很多：默认进日报
  {id:"exposure:web", group:"公网暴露扫描", name:"仅 80 / 443 对公网开放且有资源在用", def:"LOW"},
  {id:"iam:admin", group:"IAM 高权限扫描", name:"附加 AdministratorAccess 或内联 *:*", def:"HIGH"},
  {id:"iam:other", group:"IAM 高权限扫描", name:"附加清单中其他高权限策略（如 Bedrock 全权限）", def:"MEDIUM"},
  {id:"idc:admin", group:"Identity Center 扫描", name:"权限集含管理员权限", def:"HIGH"},
  {id:"idc:other", group:"Identity Center 扫描", name:"权限集含其他高权限策略（如 Bedrock 全权限）", def:"MEDIUM"},
  {id:"aa:public", group:"Access Analyzer", name:"外部访问：公开（任何人）", def:"HIGH"},
  {id:"aa:cross_account", group:"Access Analyzer", name:"外部访问：跨账号", def:"MEDIUM"},
  {id:"aa:unused", group:"Access Analyzer", name:"未使用的角色 / 权限 / 凭证", def:"LOW"},
  {id:"gd:critical", group:"GuardDuty", name:"GuardDuty 严重（Critical，严重度 9.0–10.0，如攻击序列）", def:"HIGH"},
  {id:"gd:high", group:"GuardDuty", name:"GuardDuty 高（High，7.0–8.9）", def:"HIGH"},
  {id:"gd:medium", group:"GuardDuty", name:"GuardDuty 中（Medium，4.0–6.9）", def:"MEDIUM"},
  {id:"gd:low", group:"GuardDuty", name:"GuardDuty 低（Low，1.0–3.9）", def:"LOW"},
  {id:"cspm:IAM_1", group:"IAM.x 控制项", name:"IAM.1 策略不含完全管理员权限 *:*", def:"HIGH"},
  {id:"cspm:IAM_2", group:"IAM.x 控制项", name:"IAM.2 用户不直接附加策略", def:"LOW"},
  {id:"cspm:IAM_3", group:"IAM.x 控制项", name:"IAM.3 访问密钥 90 天内轮换", def:"MEDIUM"},
  {id:"cspm:IAM_4", group:"IAM.x 控制项", name:"IAM.4 根用户无访问密钥", def:"HIGH"},
  {id:"cspm:IAM_5", group:"IAM.x 控制项", name:"IAM.5 有控制台密码的用户启用 MFA", def:"MEDIUM"},
  {id:"cspm:IAM_6", group:"IAM.x 控制项", name:"IAM.6 根用户启用硬件 MFA", def:"HIGH"},
  {id:"cspm:IAM_7", group:"IAM.x 控制项", name:"IAM.7 密码策略强度", def:"LOW"},
  {id:"cspm:IAM_8", group:"IAM.x 控制项", name:"IAM.8 移除 90 天未使用凭证", def:"MEDIUM"},
  {id:"cspm:IAM_9", group:"IAM.x 控制项", name:"IAM.9 根用户启用 MFA", def:"HIGH"},
  {id:"cspm:IAM_10", group:"IAM.x 控制项", name:"IAM.10 密码策略强度（PCI）", def:"LOW"},
  {id:"cspm:IAM_11", group:"IAM.x 控制项", name:"IAM.11 密码含大写字母", def:"LOW"},
  {id:"cspm:IAM_12", group:"IAM.x 控制项", name:"IAM.12 密码含小写字母", def:"LOW"},
  {id:"cspm:IAM_13", group:"IAM.x 控制项", name:"IAM.13 密码含符号", def:"LOW"},
  {id:"cspm:IAM_14", group:"IAM.x 控制项", name:"IAM.14 密码含数字", def:"LOW"},
  {id:"cspm:IAM_15", group:"IAM.x 控制项", name:"IAM.15 密码最短 14 位", def:"LOW"},
  {id:"cspm:IAM_16", group:"IAM.x 控制项", name:"IAM.16 禁止重复使用密码", def:"LOW"},
  {id:"cspm:IAM_17", group:"IAM.x 控制项", name:"IAM.17 密码 90 天内过期", def:"LOW"},
  {id:"cspm:IAM_18", group:"IAM.x 控制项", name:"IAM.18 已创建支持角色", def:"LOW"},
  {id:"cspm:IAM_19", group:"IAM.x 控制项", name:"IAM.19 所有 IAM 用户启用 MFA", def:"MEDIUM"},
  {id:"cspm:IAM_21", group:"IAM.x 控制项", name:"IAM.21 客户托管策略不含服务通配符", def:"HIGH"},
  {id:"cspm:IAM_22", group:"IAM.x 控制项", name:"IAM.22 移除 45 天未使用凭证", def:"MEDIUM"},
  {id:"cspm:IAM_23", group:"IAM.x 控制项", name:"IAM.23 Access Analyzer 分析器已打标签", def:"LOW"},
  {id:"cspm:IAM_24", group:"IAM.x 控制项", name:"IAM.24 IAM 角色已打标签", def:"LOW"},
  {id:"cspm:IAM_25", group:"IAM.x 控制项", name:"IAM.25 IAM 用户已打标签", def:"LOW"},
  {id:"cspm:IAM_26", group:"IAM.x 控制项", name:"IAM.26 移除已过期的 IAM 证书", def:"LOW"},
  {id:"cspm:IAM_27", group:"IAM.x 控制项", name:"IAM.27 不附加 AWSCloudShellFullAccess", def:"LOW"},
  {id:"cspm:IAM_28", group:"IAM.x 控制项", name:"IAM.28 已启用外部访问分析器", def:"MEDIUM"},
  {id:"cspm:default", group:"IAM.x 控制项", name:"其他 IAM.x 控制项", def:"LOW"},
];

const c = (p, s = "NONE", a = false, note = "") => ({primary:p, secondary:s, approval:a, note});
const DEFAULT_MATRIX = {
  "1 身份":{P1:c("ESCALATE_IR","PAGE_ONCALL",false,"凭证泄露等"),P2:c("AUTO_SSM","TICKET",true,"按 Access Analyzer 建议收敛策略"),P3:c("AUTO_SSM","NOTIFY",false,"生成变更；生产权限删除由硬规则强制审批"),P4:c("DIGEST")},
  "2 检测":{P1:c("ESCALATE_IR","PAGE_ONCALL",false,"高危事件转 Security IR"),P2:c("TICKET","DEVOPS_AGENT",false,"调查取证、写结论、开工单"),P3:c("TICKET"),P4:c("DIGEST")},
  "3 网络":{P1:c("AUTO_SSM","PAGE_ONCALL",true,"隔离实例；影响业务流量需审批"),P2:c("AUTO_ASR","TICKET",true,"更新 WAF / 防火墙规则"),P3:c("AUTO_ASR","NOTIFY"),P4:c("DIGEST")},
  "4 数据":{P1:c("AUTO_ASR","ESCALATE_IR",false,"关闭公开访问"),P2:c("AUTO_ASR","NOTIFY",false,"开启 KMS 加密"),P3:c("AUTO_ASR"),P4:c("DIGEST")},
  "5 合规":{P1:c("AUTO_CONFIG","TICKET",true),P2:c("AUTO_CONFIG","NOTIFY"),P3:c("AUTO_CONFIG"),P4:c("DEFER")},
};
const DEFAULT_ROOTCAUSE = [
  ["active_attack","正在发生的攻击","ESCALATE_IR","PAGE_ONCALL"],
  ["runtime_anomaly","运行时异常（部署 / 变更引起）","DEVOPS_AGENT","TICKET"],
  ["code_defect","根因在代码","SECURITY_AGENT_PR","TICKET"],
  ["config_drift","配置偏离","MATRIX","NONE"],
  ["accepted_exception","已登记例外","SH_RULE","NONE"],
  ["false_positive","误报","SH_RULE","DIGEST"],
];

const RECTYPES = [
  ["analysis_verdict","研判结论（标签）",true,{incident_key:"sha256…",finding_ref:{id:"arn:aws:securityhub:…/finding/…",updated_at:"2026-11-29T03:00:00Z"},label:"HIGH",label_rule:"ct:admin_policy",rule:"admin_policy"}],
  ["routing_decision","分派决策",true,{incident_key:"…",remediation:{playbook:"pb_admin",action:"AUTO_SSM",runbook:"SecLoop-DetachAdminPolicy",approval_required:true,executable:true},investigate:true,shadow:false}],
  ["action_execution","处置动作",true,{incident_key:"…",action:"AUTO_SSM",executor_role_arn:"…",execution_id:"ssm automation id",target_arn:"…",before_state_sha256:"…",after_state_sha256:"…",result:"Success",started_at:"…",ended_at:"…"}],
  ["approval","审批",true,{incident_key:"…",requested_action:"AUTO_SSM",approver:"alias",decision:"approved|rejected|timeout",comment:"…",requested_at:"…",decided_at:"…"}],
  ["alert","告警发送",true,{incident_key:"…",priority:"HIGH",kind:"alert|approval|result|report|loop",channels:["email"],groups:["oncall"],topic:"arn:aws:sns:…:secloop-alerts-high"}],
  ["verification","复测结果",true,{incident_key:"…",finding_ref:{id:"…",updated_at:"…"},recheck_source:"cspm_control|collector",result:"passed|failed",next:"archived|reinvestigate"}],
  ["config_change","控制台配置变更",true,{changed_by:"alias",appconfig_version:"12",diff:[{path:"risk.labels.ct:user_create",from:"LOW",to:"MEDIUM"}]}],
];


/* SSM Automation Runbook 目录（处置页“Runbook”按钮的说明卡片）。deployed = 由本栈部署或 AWS 托管、可直接执行 */
const SSM_DOC = (n) => `https://console.aws.amazon.com/systems-manager/documents/${n}/content?region=us-east-1`;
const RUNBOOK_CATALOG = [
  {id:"SecLoop-DetachAdminPolicy", deployed:true, owner:"本方案", desc:"从 IAM 用户 / 角色 / 组上解除发现中的托管策略（如 AdministratorAccess）。内联策略不处理（降级为通知）。",
   params:"PrincipalType、PrincipalName、PolicyArn（取自发现）", rollback:"SecLoop-ReattachPolicy", verify:"重新检查该身份的附加策略", link:SSM_DOC("SecLoop-DetachAdminPolicy"), src:"deploy/build_template.py（RunbookDetach）"},
  {id:"SecLoop-DisableAccessKey", deployed:true, owner:"本方案", desc:"把 IAM 用户的访问密钥设为 Inactive（可恢复，不删除）。",
   params:"UserName、AccessKeyId（取自发现）", rollback:"SecLoop-EnableAccessKey", verify:"密钥状态为 Inactive", link:SSM_DOC("SecLoop-DisableAccessKey"), src:"deploy/build_template.py（RunbookDisableKey）"},
  {id:"SecLoop-RestoreCloudTrail", deployed:true, owner:"本方案", desc:"对被停用的 CloudTrail trail 重新执行 StartLogging。",
   params:"TrailName（取自发现）", rollback:"", verify:"trail IsLogging = true", link:SSM_DOC("SecLoop-RestoreCloudTrail"), src:"deploy/build_template.py（RunbookTrail）"},
  {id:"AWSSupport-ContainIAMPrincipal", deployed:true, owner:"AWS 托管", desc:"隔离 IAM 用户 / 角色：禁用访问密钥、移除控制台登录、附加拒绝策略并打标签；执行前把原配置备份到 S3，可用 Action=Restore 恢复。可能中断依赖该身份的应用。",
   params:"PrincipalType、PrincipalName、Action=Contain、DryRun、备份桶", rollback:"AWSSupport-ContainIAMPrincipal（Action=Restore）", verify:"访问密钥已禁用、控制台登录已移除、已附加拒绝策略", link:SSM_DOC("AWSSupport-ContainIAMPrincipal"), src:""},
  {id:"SecLoop-IsolateEC2Instance", deployed:true, owner:"本方案", desc:"隔离 EC2 实例：把每个网卡的安全组换成不放行任何流量的 secloop-isolation（原安全组记在网卡标签上），并为每个 EBS 卷打快照留证。注意：已建立且被原安全组跟踪的连接可能持续到断开；实例不停机。",
   params:"InstanceId（取自 GuardDuty 发现）、Snapshot", rollback:"SecLoop-RestoreEC2SecurityGroups", verify:"实例各网卡只剩 secloop-isolation 安全组", link:SSM_DOC("SecLoop-IsolateEC2Instance"), src:"deploy/build_template.py（RunbookIsolateEc2）"},
  {id:"SecLoop-RestoreEC2SecurityGroups", deployed:true, owner:"本方案", desc:"回滚：按网卡标签恢复实例原来的安全组，移除隔离标签。快照保留。",
   params:"InstanceId", rollback:"", verify:"各网卡恢复原安全组", link:SSM_DOC("SecLoop-RestoreEC2SecurityGroups"), src:"deploy/build_template.py（RunbookRestoreEc2）"},
  {id:"SecLoop-RestoreTrustPolicy", deployed:false, owner:"本方案（规划中）", desc:"把角色信任策略恢复到变更前的版本。", params:"RoleName、上一版本信任策略", rollback:"", verify:"Access Analyzer 发现变为 RESOLVED", link:"", src:""},
  {id:"SecLoop-ApplyRecommendedPolicy", deployed:false, owner:"本方案（规划中）", desc:"按 Access Analyzer 未使用访问建议收紧策略。", params:"发现 ID", rollback:"SecLoop-RestorePolicyVersion", verify:"Access Analyzer 发现变为 RESOLVED", link:"", src:""},
  {id:"SecLoop-RemoveAccountAssignment", deployed:false, owner:"本方案（规划中）", desc:"删除 Identity Center 中高权限权限集的账号分配。", params:"InstanceArn、PermissionSetArn、PrincipalId", rollback:"SecLoop-RecreateAccountAssignment", verify:"下次 Identity Center 扫描无该分配", link:"", src:""},
  {id:"SecLoop-ReenableSecurityService", deployed:false, owner:"本方案（规划中）", desc:"重新开启被关闭的安全服务（GuardDuty / Security Hub 等）。", params:"服务名", rollback:"", verify:"服务状态恢复 ENABLED", link:"", src:""},
];
/* 剧本“匹配的发现类型”中的写法 → 标签规则 ID */
const MATCH_TO_LABELS = {"IAM 高权限扫描":["iam:admin","iam:other"], "Identity Center 扫描":["idc:admin","idc:other"], "Access Analyzer 外部访问":["aa:public","aa:cross_account"],
                         "Access Analyzer 未使用访问":["aa:unused"], "泄漏报告":["leak:reported"],
                         "GuardDuty IAM":["gd:critical","gd:high","gd:medium","gd:low"], "GuardDuty EC2":["gd:critical","gd:high","gd:medium","gd:low"],
                         "GuardDuty 其他":["gd:critical","gd:high","gd:medium","gd:low"],
                         "ct:sg_open_world":["ct:sg_open_world","ct:sg_open_web"], "公网暴露扫描":["exposure:sensitive","exposure:open","exposure:web"]};
/* playbooks chosen by the affected resource rather than by a rule: the page shows what they match, the labels only give the severity */
const MATCH_TITLES = {"GuardDuty IAM": "GuardDuty：IAM 用户 / 角色相关发现（凭证外泄、异常 API 调用等，按发现类型判断）",
                      "GuardDuty EC2": "GuardDuty：EC2 相关发现（挖矿、后门、木马、恶意通信、运行时可疑命令）",
                      "GuardDuty 其他": "GuardDuty：其他发现（S3、EKS、RDS、Lambda 等）"};
function playbookTitle(pb) {
  const t = pb.match.split("/").map(x => x.trim()).filter(x => MATCH_TITLES[x]);
  return t.length ? t.map(x => MATCH_TITLES[x]).join("；") : "";
}
function playbookLabels(pb) {
  const ids = new Set(LABEL_RULES.map(r => r.id));
  return pb.match.split("/").map(t => t.trim()).flatMap(t => MATCH_TO_LABELS[t] || (/^IAM\.\d+$/.test(t) ? ["cspm:" + t.replace(".", "_")] : [t])).filter(id => ids.has(id));
}

/* CloudTrail 活动检测规则。mode: realtime = EventBridge 规则；aggregate = CloudTrail Lake 定时查询 */
const CT_RULES = [
  {id:"root_usage",        L:1, mode:"realtime",  sev:"CRITICAL", name:"根用户使用", match:"userIdentity.type = Root（排除 AWS 服务调用）"},
  {id:"root_access_key",   L:1, mode:"realtime",  sev:"CRITICAL", name:"根用户创建访问密钥", match:"iam:CreateAccessKey 且调用者为 Root"},
  {id:"console_no_mfa",    L:1, mode:"realtime",  sev:"HIGH",     name:"控制台登录未使用 MFA", match:"signin:ConsoleLogin 且 additionalEventData.MFAUsed = No"},
  {id:"login_failures",    L:1, mode:"aggregate", sev:"MEDIUM",   name:"控制台登录连续失败", match:"signin:ConsoleLogin 失败 ≥ 5 次 / 10 分钟（同一用户或来源 IP）"},
  {id:"admin_policy",      L:1, mode:"realtime",  sev:"HIGH",     name:"授予高权限策略", match:"iam:Attach*Policy 附加高权限策略清单中的策略 / Put*Policy 内联 Action \"*\" + Resource \"*\""},
  {id:"access_key_create", L:1, mode:"realtime",  sev:"MEDIUM",   name:"创建 IAM 访问密钥", match:"iam:CreateAccessKey"},
  {id:"user_create",       L:1, mode:"realtime",  sev:"LOW",      name:"创建 IAM 用户 / 登录密码", match:"iam:CreateUser / CreateLoginProfile"},
  {id:"trust_change",      L:1, mode:"realtime",  sev:"MEDIUM",   name:"修改角色信任策略", match:"iam:UpdateAssumeRolePolicy"},
  {id:"mfa_removed",       L:1, mode:"realtime",  sev:"HIGH",     name:"停用 / 删除 MFA 设备", match:"iam:DeactivateMFADevice / DeleteVirtualMFADevice"},
  {id:"sso_admin_assign",  L:1, mode:"realtime",  sev:"HIGH",     name:"Identity Center 分配高权限权限集", match:"sso:CreateAccountAssignment 且权限集附加了高权限策略"},
  {id:"bulk_user_create",  L:1, mode:"realtime",  sev:"CRITICAL", name:"IAM 用户批量创建（疑似凭证泄漏）", match:"同一 IAM 用户在 N 分钟内调用 iam:CreateUser 超过 M 次（默认 5 分钟内 > 10 次；DynamoDB 滑动窗口计数）"},
  {id:"trail_tamper",      L:2, mode:"realtime",  sev:"CRITICAL", name:"CloudTrail 被停用 / 删除 / 篡改", match:"cloudtrail:StopLogging / DeleteTrail / UpdateTrail / PutEventSelectors"},
  {id:"detector_disable",  L:2, mode:"realtime",  sev:"CRITICAL", name:"安全服务被关闭", match:"guardduty:DeleteDetector / securityhub:DisableSecurityHub / config:StopConfigurationRecorder / access-analyzer:DeleteAnalyzer"},
  {id:"unusual_region",    L:2, mode:"aggregate", sev:"MEDIUM",   name:"非允许区域的 API 调用", match:"awsRegion 不在允许区域列表（排除全局服务）"},
  {id:"api_error_burst",   L:2, mode:"aggregate", sev:"MEDIUM",   name:"同一身份大量 AccessDenied", match:"errorCode = AccessDenied ≥ 20 次 / 15 分钟（侦察迹象）"},
  {id:"sg_open_world",     L:1, mode:"realtime",  sev:"HIGH",     name:"安全组对 0.0.0.0/0 开放", match:"ec2:AuthorizeSecurityGroupIngress / ModifySecurityGroupRules 新增来源 0.0.0.0/0 或 ::/0 的入站规则（按端口分级：全部端口 / 管理与数据库端口为高，仅 80/443 等为低）"},
  {id:"s3_public",         L:4, mode:"realtime",  sev:"HIGH",     name:"S3 桶被设为公开", match:"s3:PutBucketPolicy / PutBucketAcl / DeleteBucketPublicAccessBlock"},
  {id:"kms_delete",        L:4, mode:"realtime",  sev:"HIGH",     name:"KMS 密钥计划删除 / 停用", match:"kms:ScheduleKeyDeletion / DisableKey"},
];
const BATCH_RULE_LAYERS = [1, 2];
const DEPLOYED_CT_RULES = ["root_usage","root_access_key","console_no_mfa","admin_policy","access_key_create","user_create","trust_change","mfa_removed",
                           "sso_admin_assign","bulk_user_create","trail_tamper","detector_disable","sg_open_world"];

/* 处置剧本：按发现类型覆盖“层 × 优先级”矩阵。approval: auto | approve | prod_approve（生产需审批） */
const PLAYBOOKS = [
  {id:"pb_root",     match:"ct:root_usage / ct:root_access_key",             action:"ESCALATE_IR",   runbook:"",                                approval:"auto",         rollback:"",                                   verify:"复核 24 小时内无根用户调用"},
  {id:"pb_admin",    match:"ct:admin_policy",                                action:"AUTO_SSM",      runbook:"SecLoop-DetachAdminPolicy",       approval:"approve",      rollback:"SecLoop-ReattachPolicy",             verify:"重新检查该身份的附加策略"},
  {id:"pb_key",      match:"ct:access_key_create / IAM.3 / IAM.22",          action:"AUTO_SSM",      runbook:"SecLoop-DisableAccessKey",        approval:"approve", rollback:"SecLoop-EnableAccessKey",            verify:"凭证报告中密钥为 Inactive"},
  {id:"pb_leak",     match:"ct:bulk_user_create / 泄漏报告",                 action:"AUTO_SSM",      runbook:"AWSSupport-ContainIAMPrincipal",  approval:"approve",      rollback:"AWSSupport-ContainIAMPrincipal（Action=Restore）", verify:"疑似泄漏用户已隔离；其余清理由人根据 DevOps Agent 报告执行 scripts/leak-response.sh"},
  {id:"pb_contain",  match:"ct:mfa_removed / ct:console_no_mfa",             action:"AUTO_SSM",      runbook:"AWSSupport-ContainIAMPrincipal",  approval:"approve",      rollback:"AWSSupport-ContainIAMPrincipal（Action=Restore）", verify:"访问密钥已禁用、控制台登录已移除、已附加拒绝策略"},
  {id:"pb_mfa",      match:"IAM.5",                                          action:"TICKET",        runbook:"",                                approval:"auto",         rollback:"",                                   verify:"控制项 IAM.5 恢复 PASSED"},
  {id:"pb_trust",    match:"ct:trust_change / Access Analyzer 外部访问",      action:"AUTO_SSM",      runbook:"SecLoop-RestoreTrustPolicy",      approval:"approve",      rollback:"SecLoop-RestoreTrustPolicy（上一版本）", verify:"Access Analyzer 发现变为 RESOLVED"},
  {id:"pb_unused",   match:"Access Analyzer 未使用访问",                      action:"AUTO_SSM",      runbook:"SecLoop-ApplyRecommendedPolicy",  approval:"approve", rollback:"SecLoop-RestorePolicyVersion",       verify:"Access Analyzer 发现变为 RESOLVED"},
  {id:"pb_iam_scan", match:"IAM 高权限扫描",                               action:"AUTO_SSM",      runbook:"SecLoop-DetachAdminPolicy",       approval:"approve",      rollback:"SecLoop-ReattachPolicy",             verify:"重新检查该身份的附加策略"},
  {id:"pb_sso",      match:"ct:sso_admin_assign / Identity Center 扫描",      action:"APPROVAL_CHAT", runbook:"SecLoop-RemoveAccountAssignment", approval:"approve",      rollback:"SecLoop-RecreateAccountAssignment",  verify:"下次 Identity Center 扫描无该分配"},
  {id:"pb_trail",    match:"ct:trail_tamper",                                action:"AUTO_SSM",      runbook:"SecLoop-RestoreCloudTrail",       approval:"auto",         rollback:"",                                   verify:"trail IsLogging = true"},
  {id:"pb_detector", match:"ct:detector_disable",                            action:"AUTO_SSM",      runbook:"SecLoop-ReenableSecurityService", approval:"auto",         rollback:"",                                   verify:"服务状态恢复 ENABLED"},
  {id:"pb_gd_iam",   match:"GuardDuty IAM",                                  action:"AUTO_SSM",      runbook:"AWSSupport-ContainIAMPrincipal",  approval:"approve",      rollback:"AWSSupport-ContainIAMPrincipal（Action=Restore）", verify:"访问密钥已禁用、控制台登录已移除、已附加拒绝策略"},
  {id:"pb_gd_ec2",   match:"GuardDuty EC2",                                  action:"AUTO_SSM",      runbook:"SecLoop-IsolateEC2Instance",      approval:"approve",      rollback:"SecLoop-RestoreEC2SecurityGroups",   verify:"实例各网卡只剩 secloop-isolation 安全组"},
  {id:"pb_gd_other", match:"GuardDuty 其他",                                 action:"NOTIFY",        runbook:"",                                approval:"auto",         rollback:"",                                   verify:"人工确认后在 Security Hub / GuardDuty 关闭"},
  {id:"pb_recon",    match:"ct:login_failures / ct:api_error_burst / ct:unusual_region", action:"NOTIFY", runbook:"",                           approval:"auto",         rollback:"",                                   verify:"DevOps Agent 报告确认后人工关闭"},
  {id:"pb_sg",       match:"ct:sg_open_world / 公网暴露扫描",                 action:"NOTIFY",        runbook:"",                                approval:"auto",         rollback:"",                                   verify:"下次公网暴露扫描不再报告该安全组（扫描后自动关闭）"},
  {id:"pb_s3",       match:"ct:s3_public / S3.1 / S3.8",                     action:"AUTO_ASR",      runbook:"ASR：开启 S3 阻止公开访问",        approval:"auto",         rollback:"",                                   verify:"控制项 S3.8 恢复 PASSED"},
  {id:"pb_kms",      match:"ct:kms_delete",                                  action:"AUTO_SSM",      runbook:"SecLoop-CancelKeyDeletion",       approval:"approve",      rollback:"",                                   verify:"密钥状态恢复 Enabled"},
];
const APPROVAL_MODES = [["auto","自动执行"],["approve","需审批"]];
const APPROVAL_METHODS = [
  ["console","通知 + 审批页（需部署带认证的审批页）"],
  ["ticket","工单系统（Jira / ServiceNow）"],
];
const CHANNELS = [["email","邮件（SES）"]];
const WHEN_OPTS = [["immediate","立即告警"],["digest","日报汇总"],["none","不告警"]];


/* 前置条件：客户账号可能未开启这些服务。for：哪些配置需要它
 *   "*" = 始终需要；source id = 启用该来源时；"agent" = 攻击调查；"email" / "wecom" / "approval" = 告警与审批；"multiRegion" = 区域数 > 1 */
const PREREQS = [
  {id:"sh_cspm", for:["*"], name:"Security Hub CSPM 已启用", svc:"Security Hub",
   why:"汇聚中心；自定义发现（CloudTrail 检测、扫描器）通过 BatchImportFindings 导入需要 CSPM",
   check:"aws securityhub describe-hub", enable:"aws securityhub enable-security-hub --no-enable-default-standards",
   cost:"不启用安全标准时无检查费；导入事件每账号区域每月前 1 万条免费", scope:"每账号、每区域"},
  {id:"sh_v2", for:["*"], optional:true, name:"新版 Security Hub（统一视图，可选）", svc:"Security Hub",
   why:"统一查看 CSPM、Access Analyzer 等发现与暴露分析；自定义发现能否显示待验证",
   check:"aws securityhub describe-security-hub-v2", enable:"aws securityhub enable-security-hub-v2", cost:"按新版 Security Hub 定价", scope:"每账号"},
  {id:"sh_agg", for:["multiRegion"], name:"Security Hub 跨区域聚合", svc:"Security Hub",
   why:"多区域时把发现汇聚到一个区域", check:"aws securityhub list-finding-aggregators",
   enable:"aws securityhub create-finding-aggregator --region-linking-mode ALL_REGIONS", cost:"无额外费用", scope:"聚合区域"},
  {id:"aa_ext", for:["aa_ext"], name:"Access Analyzer 外部访问分析器", svc:"IAM Access Analyzer",
   why:"产生外部 / 公开访问发现", check:"aws accessanalyzer list-analyzers --type ACCOUNT",
   enable:"aws accessanalyzer create-analyzer --analyzer-name secloop-external --type ACCOUNT", cost:"免费", scope:"每账号、每区域"},
  {id:"gd", for:["gd"], name:"GuardDuty 已启用", svc:"Amazon GuardDuty",
   why:"产生威胁检测发现（经 Security Hub CSPM 进入闭环）；区域内没有 detector 时由栈开启默认功能，已有 detector 不修改",
   check:"aws guardduty list-detectors", enable:"aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES",
   cost:"按分析的 CloudTrail 事件、VPC 流 / DNS 日志与各保护计划数据量计费；每个区域首次开启有 30 天免费试用", scope:"每账号、每区域"},
  {id:"aa_unused", for:["aa_unused"], name:"Access Analyzer 未使用访问分析器", svc:"IAM Access Analyzer",
   why:"产生未使用角色 / 权限 / 凭证发现", check:"aws accessanalyzer list-analyzers --type ACCOUNT_UNUSED_ACCESS",
   enable:"aws accessanalyzer create-analyzer --analyzer-name secloop-unused --type ACCOUNT_UNUSED_ACCESS --configuration '{\"unusedAccess\":{\"unusedAccessAge\":90}}'",
   cost:"按分析的角色和用户数计费", scope:"每账号（IAM 为全局，建一个即可）"},
  {id:"aa_sh", for:["aa_ext","aa_unused"], name:"Access Analyzer → Security Hub 集成", svc:"Security Hub",
   why:"Access Analyzer 发现需进入 Security Hub", check:"aws securityhub list-enabled-products-for-import",
   enable:"两项服务都启用后默认集成；如未出现，在 Security Hub 集成页启用 IAM Access Analyzer", cost:"无", scope:"每账号、每区域"},
  {id:"ct_trail", for:["ct_detect"], name:"多区域 CloudTrail trail（记录管理事件，日志已开启）", svc:"CloudTrail",
   why:"EventBridge 接收“AWS API Call via CloudTrail”事件需要已开启日志的 trail；也是取证来源",
   check:"aws cloudtrail describe-trails && aws cloudtrail get-trail-status --name <trail>",
   enable:"aws cloudtrail create-trail --name secloop-trail --s3-bucket-name <日志桶> --is-multi-region-trail && aws cloudtrail start-logging --name secloop-trail",
   cost:"管理事件第一份副本免费；S3 存储另计", scope:"每账号（或组织 trail）"},
  {id:"ct_lake", for:["ct_detect"], name:"CloudTrail Lake 事件数据存储（聚合规则用）", svc:"CloudTrail",
   why:"登录连续失败、非允许区域调用、大量 AccessDenied 需要按时间窗统计", check:"aws cloudtrail list-event-data-stores",
   enable:"aws cloudtrail create-event-data-store --name secloop-ct-lake --retention-period 90", cost:"按摄取 GB 与查询扫描量计费", scope:"每账号（或组织）"},
  {id:"eb_region", for:["ct_detect"], name:"身份类实时规则部署在 us-east-1", svc:"EventBridge",
   why:"IAM、登录等全局服务事件在 us-east-1 投递", check:"aws events list-rules --name-prefix secloop-ct --region us-east-1",
   enable:"由部署脚本创建，无需手动开启", cost:"自定义规则匹配的 AWS 服务事件不额外收费（以官网为准）", scope:"us-east-1"},
  {id:"idc", for:["idc_scan"], name:"IAM Identity Center 组织实例", svc:"IAM Identity Center",
   why:"扫描权限集与账号分配；组织实例只能在组织管理账号中启用；扫描器部署在管理账号或 Identity Center 委派管理员账号；账号实例不支持权限集，此时扫描器跳过", check:"aws sso-admin list-instances && aws sso-admin list-permission-sets --instance-arn <实例>（账号实例会返回 ValidationException）",
   enable:"在组织管理账号的控制台启用 IAM Identity Center（组织实例）", cost:"免费", scope:"组织"},
  {id:"contain_rb", for:["contain"], name:"AWSSupport-ContainIAMPrincipal 可用 + 隔离备份桶", svc:"Systems Manager",
   why:"身份隔离使用 AWS 托管 Runbook；隔离前把原配置备份到专用 S3 桶（由部署创建，私有、加密），用于 Restore 回滚",
   check:"aws ssm describe-document --name AWSSupport-ContainIAMPrincipal --query Document.Status", enable:"随部署创建备份桶与执行角色权限",
   cost:"S3 存储（备份 JSON，极小）", scope:"每账号、每区域"},
  {id:"iam_read", for:["iam_scan"], name:"IAM 读取权限（GetAccountAuthorizationDetails）", svc:"IAM",
   why:"一次性读取用户 / 组 / 角色及其附加策略和内联策略；多账号时需在每个账号部署可被扫描器扮演的只读角色", check:"aws iam get-account-authorization-details --max-items 1",
   enable:"随部署创建（扫描器角色）；多账号：用 StackSets 下发只读角色（后续版本）", cost:"免费", scope:"每账号"},
  {id:"config_rec", for:["cspm_iam","cspm_ec2","cspm_other","cspm_s3","cspm_kms","conf_pack"], name:"Config 记录器在记录（至少记录 IAM 资源类型）", svc:"Config",
   why:"IAM.x 等 CSPM 控制项依赖 Config；没有记录器时由栈创建 secloop-config（只记录 IAM 用户 / 角色 / 组 / 策略）；已有但未记录时需人工处理", check:"aws configservice describe-configuration-recorder-status",
   enable:"aws configservice put-configuration-recorder ... && aws configservice start-configuration-recorder ...", cost:"按配置项与规则评估计费", scope:"每账号、每区域"},
  {id:"gd", for:["gd","gd_s3","gd_rt"], name:"GuardDuty 检测器", svc:"GuardDuty", why:"产生威胁发现",
   check:"aws guardduty list-detectors", enable:"aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES", cost:"按分析的事件 / 日志量计费", scope:"每账号、每区域"},
  {id:"insp", for:["insp_ec2","insp_ecr","insp_lambda"], name:"Inspector 已启用对应扫描类型", svc:"Inspector", why:"产生漏洞与可达性发现",
   check:"aws inspector2 batch-get-account-status", enable:"aws inspector2 enable --resource-types EC2", cost:"按实例 / 镜像 / 函数计费", scope:"每账号、每区域"},
  {id:"macie", for:["macie","macie_sdd"], name:"Macie 已启用（未暂停）", svc:"Macie", why:"产生敏感数据发现",
   check:"aws macie2 get-macie-session", enable:"aws macie2 enable-macie", cost:"按桶数与扫描量计费", scope:"每账号、每区域"},
  {id:"support", for:["ta"], name:"Business 及以上支持计划", svc:"Trusted Advisor", why:"Trusted Advisor API 需要",
   check:"aws trustedadvisor list-recommendations --max-items 1", enable:"在 AWS 支持中心变更支持计划", cost:"支持计划费用", scope:"每账号"},
  {id:"fms", for:["fms"], name:"Firewall Manager 管理员账号", svc:"Firewall Manager", why:"需 Organizations 与 FMS 管理员",
   check:"aws fms get-admin-account", enable:"aws fms associate-admin-account --admin-account <账号>", cost:"按策略计费", scope:"组织"},
  {id:"shield", for:["shield"], name:"Shield Advanced 订阅", svc:"Shield", why:"DDoS 事件来源", check:"aws shield describe-subscription",
   enable:"aws shield create-subscription（1 年承诺，需确认）", cost:"订阅费", scope:"组织"},
  {id:"agent_space", for:["agent"], name:"DevOps Agent：安全调查 Agent Space + 只读 IAM 角色", svc:"DevOps Agent",
   why:"攻击调查类案件提交到该 Agent Space；区域需支持 DevOps Agent", check:"aws devops-agent list-agent-spaces",
   enable:"aws devops-agent create-agent-space ...（参数开发时实测）", cost:"按调查时长计费（单价待确认）", scope:"每账号"},
  {id:"ses_identity", for:["ses"], name:"SES 发件地址（或其域名）已验证；沙箱中收件人也需验证", svc:"SES", why:"告警邮件经 SES 发送；SES 只能用已验证的身份发信，沙箱账号只能发给已验证地址",
   check:"aws sesv2 get-email-identity --email-identity <地址或域名>；aws sesv2 get-account（ProductionAccessEnabled）", enable:"aws sesv2 create-email-identity --email-identity <地址或域名>，按邮件 / DNS 完成验证；需要发给任意地址时申请生产访问", cost:"按发送量计费", scope:"每区域"},
];


/* Trusted Advisor 安全检查与 Security Hub CSPM 控制项对照。
 * overlap: full = CSPM 控制项完全覆盖；partial = 部分覆盖；none = TA 独有
 * CSPM 控制项 ID 与标题已用 securityhub list-security-control-definitions 核对（2026-12-02） */
const TA_CHECKS = [
  {id:"ct_logging",   area:"日志",   name:"AWS CloudTrail Management Events Logging", cspm:["CloudTrail.1","CloudTrail.3"], overlap:"full"},
  {id:"aa_external",  area:"身份",   name:"IAM Access Analyzer - external access", cspm:["IAM.28"], overlap:"full"},
  {id:"sg_ports",     area:"网络",   name:"Security Groups - Specific Ports Unrestricted / Unrestricted Access", cspm:["EC2.13","EC2.14","EC2.18","EC2.19","EC2.53","EC2.54"], overlap:"full"},
  {id:"ak_rotation",  area:"身份",   name:"IAM Access Key Rotation", cspm:["IAM.3"], overlap:"full", note:"阈值不同：IAM.3 为 90 天"},
  {id:"root_ak",      area:"身份",   name:"Root User Access Key", cspm:["IAM.4"], overlap:"full"},
  {id:"root_mfa",     area:"身份",   name:"MFA on Root Account", cspm:["IAM.9","IAM.6"], overlap:"full"},
  {id:"pwd_policy",   area:"身份",   name:"IAM Password Policy", cspm:["IAM.7","IAM.10–IAM.17"], overlap:"full"},
  {id:"lambda_rt",    area:"计算",   name:"AWS Lambda Functions Using Deprecated Runtimes", cspm:["Lambda.2"], overlap:"full"},
  {id:"alb_tg_tls",   area:"网络",   name:"ALB Target Groups encrypted protocol", cspm:["ELB.22","ELB.21"], overlap:"full"},
  {id:"ebs_snap",     area:"数据",   name:"Amazon EBS Public Snapshots", cspm:["EC2.1"], overlap:"full"},
  {id:"rds_snap",     area:"数据",   name:"Amazon RDS Public Snapshots", cspm:["RDS.1"], overlap:"full"},
  {id:"s3_perms",     area:"数据",   name:"Amazon S3 Bucket Permissions", cspm:["S3.1","S3.2","S3.3","S3.8"], overlap:"partial", note:"TA 还检查 ACL 授权；外部访问另由 Access Analyzer 覆盖"},
  {id:"elb_listener", area:"网络",   name:"ELB Listener Security", cspm:["ELB.3","ELB.8","ELB.17","ELB.18"], overlap:"partial"},
  {id:"cf_origin",    area:"网络",   name:"CloudFront SSL Certificate on the Origin Server", cspm:["CloudFront.9","CloudFront.10"], overlap:"partial", note:"TA 检查源站证书有效期 / 有效性"},
  {id:"cf_iam_cert",  area:"网络",   name:"CloudFront Custom SSL Certificates in the IAM Certificate Store", cspm:["IAM.26"], overlap:"partial", note:"IAM.26 只看已过期，TA 还提示即将过期"},
  {id:"rds_sg",       area:"网络",   name:"Amazon RDS Security Group Access Risk", cspm:["RDS.2","EC2.18","EC2.19"], overlap:"partial"},
  {id:"alb_sg",       area:"网络",   name:"Application Load Balancer security group", cspm:[], overlap:"none", note:"ALB 安全组放行了监听器未使用的端口"},
  {id:"clb_sg",       area:"网络",   name:"Classic Load Balancer Security Groups", cspm:[], overlap:"none"},
  {id:"saml_idp",     area:"身份",   name:"IAM SAML 2.0 Identity Provider", cspm:[], overlap:"none", note:"判断账号是否使用集中身份（SAML IdP 或 Identity Center）；与 Identity Center 扫描不重复：扫描器检查权限集与分配，未启用 Identity Center 时跳过、不产生发现"},
  {id:"efs_tls",      area:"数据",   name:"Amazon EFS clients not using data-in-transit encryption", cspm:[], overlap:"none", note:"EFS.* 控制项只覆盖静态加密与备份"},
  {id:"r53_spf",      area:"DNS",    name:"Amazon Route 53 MX Resource Record Sets and Sender Policy Framework", cspm:[], overlap:"none"},
  {id:"r53_cname_s3", area:"DNS",    name:"Amazon Route 53 mismatching CNAME records pointing directly to S3 buckets", cspm:[], overlap:"none", note:"子域名接管风险"},
  {id:"ubuntu_eoss",  area:"计算",   name:"Amazon EC2 instances with Ubuntu LTS end of standard support", cspm:[], overlap:"none"},
  {id:"exposed_keys", area:"身份",   name:"Exposed Access Keys", cspm:[], overlap:"none", note:"检测公开代码库中泄露的访问密钥；需确认在目标账号中可用"},
];


/* TA 优先时需要禁用的 CSPM 控制项（只禁用“完全覆盖”的；部分覆盖的保留，以免丢失 TA 不覆盖的内容） */
function cspmControlsToDisable(cfg) {
  const on = cfg.ingestion.sources, mode = (cfg.ingestion.params.ta || {}).importMode || "ta_first";
  if (!on.ta || mode !== "ta_first") return [];
  const expand = (id) => { const m = id.match(/^IAM\.(\d+)–IAM\.(\d+)$/); if (!m) return [id]; const out = []; for (let i = +m[1]; i <= +m[2]; i++) out.push("IAM." + i); return out; };
  return [...new Set(TA_CHECKS.filter(c => c.overlap === "full").flatMap(c => c.cspm.flatMap(expand)))];
}

/* 当前配置下哪些 TA 检查会导入：返回 {id: true|false} */
function taImportPlan(cfg) {
  const on = cfg.ingestion.sources, mode = (cfg.ingestion.params.ta || {}).importMode || "auto";
  const cspmActive = on.config && SOURCES.some(x => x.cspm && on[x.id]);
  return Object.fromEntries(TA_CHECKS.map(c => {
    let imp = true;
    if (mode === "tonly") imp = c.overlap === "none";
    else if (mode === "auto" && cspmActive) imp = c.overlap !== "full";
    return [c.id, imp];
  }));
}

/* ------------------------------------------------------------------ 默认配置 */
function defaults() {
  return {
    version: 7,
    organization: {enabled:false, mode:"monitor", scope:"all", accounts:[]},   // mode: monitor（仅监测）| remediate（监测与处置）；scope: all | selected（accounts 为纳管账号 ID）；只能在控制台“组织管理”页开启（推荐部署在由管理账号授权的独立安全账号）
    prereqs: {},
    identityRisk: {policies:"arn:aws:iam::aws:policy/AdministratorAccess,arn:aws:iam::aws:policy/AmazonBedrockFullAccess", inlineWildcard:true},  // 高权限策略清单：扫描器与“授予高权限策略”规则共用   // 账号 → prod | nonprod | sandbox；未列出的账号按 default（默认按生产对待）
    sizing: Object.fromEntries(SIZING.map(([k,,v]) => [k, v])),
    prices: Object.fromEntries(Object.entries(PRICES).map(([k, o]) => [k, o.v])),
    ingestion: {
      sources: Object.fromEntries(SOURCES.map(s => [s.id, s.on])),
      params: Object.fromEntries(SOURCES.filter(s => s.params).map(s => [s.id, Object.fromEntries(s.params.filter(p => p[2] !== "note").map(p => [p[0], p[3]]))])),
      ctRules: Object.fromEntries(CT_RULES.map(r => [r.id, {on: true, sev: r.sev}])),
    },
    risk: {
      levels: {
        HIGH:   {label:"高", color:"#d03b3b", desc:"CloudTrail 规则与泄漏报告交 DevOps Agent 调查"},
        MEDIUM: {label:"中", color:"#fab219", desc:""},
        LOW:    {label:"低", color:"#8a93a6", desc:""},
      },
      labels: Object.fromEntries(LABEL_RULES.map(r => [r.id, r.def])),
    },
    notify: {
      ses: {from:""},                                   // SES 发件地址（已验证的邮箱或其域名下的地址）
      defaultTo: ["security-oncall@example.com"],       // 某条发现未填写收件人时使用
      rules: Object.fromEntries(LABEL_RULES.map(r => [r.id, {when: r.def === "LOW" || r.digest ? "digest" : "immediate", to: []}])),   // 按发现：告警时机 + 收件人（digest:true = 默认日报）
      digest: {time:"09:30", to:[]},
      loopFailure: {to:[]},                             // 闭环异常（采集 / 处置失败、复测未通过）
    },
    analysis: {
      agent: {engine:"devops_agent", agentSpaceId:"", invoke:"create-backlog-task", taskPriority:"CRITICAL",
              pollMinutes:5, timeoutMinutes:120, monthlyHoursAlert:80, guardrailOn:true, readOnlyRole:true},
      leak: {lookbackMinutes:10080},   // 凭证泄漏调查默认回溯（分钟）；人工报告可指定起始时间
    },
    routing: {
      playbooks: PLAYBOOKS.map(p => ({...p, on:true})),
    },
    audit: {
      bucket:"org-security-audit-log-<account-id>", region:"us-east-1", kmsKeyArn:"", prefix:"ai-security-loop/",
      objectLock:"GOVERNANCE", retentionDays:365, iaAfter:30, glacierAfter:180, expireAfter:2555,
      format:"jsonl", partition:"record_type=/year=/month=/day=", versioning:true, blockPublic:true,
      types: Object.fromEntries(RECTYPES.map(([k,,on]) => [k, on])),
      storeAISummary:true, storeEvidenceSnippets:false,
      sizing: {recordsPerMonth:0, avgKB:3},
    },
  };
}


function merge(base, over) {
  if (over === null || typeof over !== "object" || Array.isArray(over) || typeof base !== "object" || Array.isArray(base)) return over === undefined ? base : over;
  const o = {...base};
  for (const k of Object.keys(over)) o[k] = k in base ? (k === "playbooks" ? mergeById(base[k], over[k]) : merge(base[k], over[k])) : over[k];
  return o;
}
/* playbooks of an older deployment are kept as they are; playbooks added in a newer version are appended with their defaults */
function mergeById(base, over) {
  if (!Array.isArray(base) || !Array.isArray(over)) return over;
  const have = new Set(over.map(x => x.id));
  return [...over, ...base.filter(x => !have.has(x.id))];
}

const price = (cfg, k) => Number(cfg.prices[k]) || 0;
function cspmTiered(cfg, checksPerAR) {
  const t1 = Math.min(checksPerAR, 100000), t2 = Math.min(Math.max(checksPerAR - 100000, 0), 400000), t3 = Math.max(checksPerAR - 500000, 0);
  return t1 * price(cfg, "cspm_t1") + t2 * price(cfg, "cspm_t2") + t3 * price(cfg, "cspm_t3");
}
function ingestCosts(cfg) {
  const s = cfg.sizing, on = cfg.ingestion.sources, ar = s.accounts * s.regions, rows = {};
  const cspm = SOURCES.filter(x => x.cspm);
  const perAR = Object.fromEntries(cspm.map(x => [x.id, Math.max(0, x.checks(s))]));
  const totalOnAR = cspm.filter(x => on[x.id]).reduce((a, x) => a + perAR[x.id], 0);
  const cspmCostAR = cspmTiered(cfg, totalOnAR);
  for (const x of SOURCES) {
    let qty, cost, qtyText;
    if (x.cspm) {
      qty = perAR[x.id] * ar;
      cost = totalOnAR > 0 ? cspmCostAR * ar * (perAR[x.id] / totalOnAR) : perAR[x.id] * price(cfg, "cspm_t1") * ar;
      if (!on[x.id]) cost = perAR[x.id] * price(cfg, "cspm_t1") * ar;
      qtyText = Math.round(qty).toLocaleString() + " 次检查";
    } else {
      const q = x.q(s);
      if (Array.isArray(x.p)) {
        cost = q.a * price(cfg, x.p[0]) + q.b * price(cfg, x.p[1]);
        qtyText = `${Math.round(q.a).toLocaleString()} / ${Math.round(q.b).toLocaleString()} ${x.qu}`;
      } else {
        const mult = x.per === "accounts" ? s.accounts : 1;
        cost = x.p ? q * mult * price(cfg, x.p) : 0;
        qtyText = x.p ? `${Math.round(q * mult).toLocaleString()} ${x.per === "accounts" ? "采集器×账号" : x.qu}` : "-";
      }
    }
    rows[x.id] = {cost, qtyText};
  }
  const anyCustom = SOURCES.some(x => x.custom && on[x.id]);
  const ingestEv = anyCustom ? Math.max(0, s.customFindings - 10000) * price(cfg, "sh_ingest") * ar : 0;
  const total = SOURCES.filter(x => on[x.id]).reduce((a, x) => a + rows[x.id].cost, 0) + ingestEv;
  return {rows, ingestEv, total};
}
function analysisCosts(cfg) {
  const a = cfg.analysis, z = a.costSizing, items = [];
  if (a.modes.attack) items.push(["攻击调查（DevOps Agent）", z.attackCases * z.agentHoursPerCase * price(cfg, "agent_hour"), `${z.attackCases} 案 × ${z.agentHoursPerCase} 小时`]);
  if (a.evidence.detective.freq !== "off") items.push(["Detective", z.detectiveGB * price(cfg, "detective"), `${z.detectiveGB} GB`]);
  const lakeOn = ["flow","s3data","waf"].some(k => a.evidence[k].freq !== "off");
  if (lakeOn) items.push(["Security Lake", z.secLakeGB * price(cfg, "sec_lake"), `${z.secLakeGB} GB`]);
  items.push(["Athena / Lake 查询", z.queryTB * price(cfg, "athena"), `${z.queryTB} TB 扫描`]);
  const cases = (a.modes.attack ? z.attackCases : 0) + (a.modes.triage ? z.triageCases : 0);
  items.push(["Step Functions", cases * z.sfnTransitions / 1000 * price(cfg, "sfn"), `${cases} 案 × ${z.sfnTransitions} 次转换`]);
  return {items, total: items.reduce((t, i) => t + i[1], 0), cases};
}
function auditCosts(cfg) {
  const au = cfg.audit, z = au.sizing;
  const n = z.recordsPerMonth > 0 ? z.recordsPerMonth : estRecords(cfg);
  const gbMonth = n * z.avgKB / 1024 / 1024;
  // 稳态存量：按生命周期分段（月）
  const m = (d) => d / 30;
  const life = au.expireAfter > 0 ? m(au.expireAfter) : 84;
  const stdM = Math.min(m(au.iaAfter || life), life), iaM = Math.max(0, Math.min(m(au.glacierAfter || life), life) - stdM), glM = Math.max(0, life - stdM - iaM);
  const items = [
    ["S3 标准", gbMonth * stdM * price(cfg, "s3_std"), `${(gbMonth * stdM).toFixed(2)} GB`],
    ["S3 标准-IA", gbMonth * iaM * price(cfg, "s3_ia"), `${(gbMonth * iaM).toFixed(2)} GB`],
    ["S3 Glacier", gbMonth * glM * price(cfg, "s3_glacier"), `${(gbMonth * glM).toFixed(2)} GB`],
    ["PUT 请求", n / 1000 * price(cfg, "s3_put"), `${n.toLocaleString()} 条`],
  ];
  return {items, total: items.reduce((t, i) => t + i[1], 0), n, gbMonth};
}
function estRecords(cfg) {
  const a = analysisCosts(cfg), on = cfg.audit.types;
  const perCase = ["analysis_verdict","routing_decision","verification"].filter(k => on[k]).length + (on.action_execution ? 0.7 : 0) + (on.approval ? 0.2 : 0) + (on.alert ? 0.3 : 0);
  const reruns = 1.5;
  return Math.round(a.cases * perCase * reruns + (on.config_change ? 20 : 0));
}


/* 根据当前配置计算需要的前置条件，返回 [{...prereq, reasons:[...], confirmed}] */
function requiredPrereqs(cfg) {
  const on = cfg.ingestion.sources, n = cfg.notify, name = Object.fromEntries(SOURCES.map(x => [x.id, x.name]));
  const flags = {
    "*": "始终需要",
    multiRegion: cfg.sizing.regions > 1 ? `启用区域数 ${cfg.sizing.regions}` : null,
    agent: "攻击调查（DevOps Agent）",
    ses: n.ses && n.ses.from ? "邮件告警（SES）" : null,
    contain: cfg.routing.playbooks.some(p => p.on && p.runbook === "AWSSupport-ContainIAMPrincipal") ? "处置剧本：身份隔离" : null,
  };
  const out = [];
  for (const p of PREREQS) {
    const reasons = p.for.map(f => f in flags ? flags[f] : (on[f] ? name[f] : null)).filter(Boolean);
    if (reasons.length) out.push({...p, reasons, confirmed: !!(cfg.prereqs || {})[p.id]});
  }
  return out;
}



/* the recipients an alert for this finding goes to */
function recipientsOf(cfg, ruleId) {
  const r = (cfg.notify.rules || {})[ruleId];
  return r && r.to && r.to.length ? r.to : cfg.notify.defaultTo;
}

function validate(cfg) {
  const v = [], a = cfg.analysis, on = cfg.ingestion.sources, n = cfg.notify, EM = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
  if (!a.agent.agentSpaceId) v.push(["warn", "未填写安全调查 Agent Space ID：高标签事件不会触发 DevOps Agent 调查。"]);
  if ((on.iam_scan || on.idc_scan || on.ct_detect) && !String(cfg.identityRisk.policies || "").trim() && !cfg.identityRisk.inlineWildcard) v.push(["err", "高权限策略清单为空：IAM / Identity Center 扫描与“授予高权限策略”规则不会产生发现。"]);
  for (const x of LABEL_RULES) if (!LEVELS.includes(cfg.risk.labels[x.id])) v.push(["err", `规则“${x.name}”的标签无效。`]);
  if (!n.ses.from) v.push(["warn", "未填写 SES 发件地址：不发送邮件（告警只记录在审计日志与 Security Hub）。"]);
  else if (!EM.test(n.ses.from)) v.push(["err", "SES 发件地址格式不正确。"]);
  if (!n.defaultTo.length) v.push(["warn", "未填写默认收件人：没有单独填写收件人的发现不会发邮件。"]);
  const check = (nm, to) => (to || []).filter(x => !EM.test(x)).forEach(x => v.push(["err", `${nm}：收件人“${x}”格式不正确。`]));
  check("默认收件人", n.defaultTo); check("日报", n.digest.to); check("闭环异常", n.loopFailure.to);
  for (const x of LABEL_RULES) check(x.name, (n.rules[x.id] || {}).to);
  if (!/^\d{2}:\d{2}$/.test(n.digest.time)) v.push(["err", "日报发送时间格式应为 HH:MM。"]);
  if (!on.config && on.cspm_iam) v.push(["err", "IAM.x 控制项依赖 Config 记录。"]);
  if (!v.length) v.push(["ok", "未发现问题。"]);
  return v;
}

function costs(cfg) {
  const i = ingestCosts(cfg).total, a = analysisCosts(cfg).total, u = auditCosts(cfg).total;
  return {ingest:+i.toFixed(2), analysis:+a.toFixed(2), audit:+u.toFixed(2), total:+(i + a + u).toFixed(2)};
}


/* 可设置值的约束，供 CLI set 校验使用（键为通配路径，* 匹配任意一段） */
const SEV_IDS = ["CRITICAL","HIGH","MEDIUM","LOW"];
const ROUTE_IDS = ROUTES.map(r => r[0]);
const ENUMS = [
  ["risk.labels.*", LEVELS],
  ["notify.policy.*.when", WHEN_OPTS.map(w => w[0])],
  ["ingestion.params.gd.publishingFrequency", ["FIFTEEN_MINUTES","ONE_HOUR","SIX_HOURS"]], ["audit.format", ["jsonl","parquet"]],
  ["routing.playbooks.*.approval", APPROVAL_MODES.map(m => m[0])],
  ["routing.playbooks.*.action", ROUTE_IDS], ["ingestion.params.ta.importMode", TA_IMPORT_MODES.map(m => m[0])],
  ["audit.objectLock", ["GOVERNANCE","COMPLIANCE","NONE"]], ["audit.format", ["jsonl","parquet"]],
];
function enumFor(path) {
  const segs = path.split(".");
  for (const [pat, vals] of ENUMS) {
    const ps = pat.split(".");
    if (ps.length === segs.length && ps.every((p, i) => p === "*" || p === segs[i])) return vals;
  }
  return null;
}

const M = {LEVELS, LABEL_RULES, recipientsOf, RUNBOOK_CATALOG, playbookLabels, playbookTitle, DEPLOYED_CT_RULES, TA_CHECKS, TA_IMPORT_MODES, taImportPlan, cspmControlsToDisable, PREREQS, requiredPrereqs, CT_RULES, BATCH_RULE_LAYERS, PLAYBOOKS, APPROVAL_MODES, APPROVAL_METHODS, CHANNELS, WHEN_OPTS, PRICES, SIZING, SOURCES, EVIDENCE, FREQ_OPTS, ROUTES, RNAME, LAYERS, PRIOS, DEFAULT_MATRIX, DEFAULT_ROOTCAUSE, RECTYPES,
           ENUMS, enumFor, defaults, merge, ingestCosts, analysisCosts, auditCosts, estRecords, validate, costs};
if (typeof module !== "undefined" && module.exports) module.exports = M; else root.SecLoopModel = M;
})(typeof window !== "undefined" ? window : globalThis);
