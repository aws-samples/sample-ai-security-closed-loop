// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React, {useEffect, useRef, useState} from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";
import Button from "@cloudscape-design/components/button";
import Alert from "@cloudscape-design/components/alert";
import Modal from "@cloudscape-design/components/modal";
import Box from "@cloudscape-design/components/box";
import Spinner from "@cloudscape-design/components/spinner";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import Tiles from "@cloudscape-design/components/tiles";
import {api, Muted} from "../common.jsx";

/* access mode for the organization: what SecLoop may do in member accounts */
const MODES = [
  {value: "monitor", label: "仅监测（Monitor）", description: "汇聚所有账号的发现、告警、DevOps Agent 调查，并在告警中给出处置建议（可直接执行的命令）；不在任何账号执行 Runbook。成员账号中不部署处置执行角色和 Runbook。"},
  {value: "remediate", label: "监测与处置（Remediate）", description: "在仅监测的基础上，按处置剧本在发现所在账号执行 Runbook（自动或审批后）。成员账号中部署处置执行角色与 SecLoopOrg-* Runbook。"},
];
const modeName = (m) => (MODES.find(x => x.value === m) || MODES[0]).label;

const ENABLE_STEPS = [
  "开启 CloudFormation StackSets、Access Analyzer、Security Hub 的组织可信访问（已开启的跳过）",
  "把本账号设为 Security Hub 委派管理员，现有账号加入 Security Hub，新账号自动开启",
  "创建组织级 Access Analyzer（外部访问、未使用访问；已存在的跳过）",
  "创建组织 CloudTrail trail（成员账号的 CloudTrail 事件需要 trail 才会进入 EventBridge；已有组织 trail 时跳过）",
  "用 StackSet 在每个成员账号部署：成员角色、CloudTrail 事件转发规则、AWS Config 记录器（仅 IAM 资源，账号已有记录器时不动）；监测与处置模式另外部署处置执行角色与 Runbook",
  "本账号新增组织事件总线；IAM 高权限扫描遍历所有账号；处置与复测在发现所在账号执行",
];

export default function Organization({stack}) {
  const [st, setSt] = useState(null), [err, setErr] = useState(""), [ask, setAsk] = useState(null), [run, setRun] = useState(null);
  const [mode, setMode] = useState("monitor");
  const timer = useRef(null);
  const load = async () => { setErr(""); try { setSt(await api("/api/org")); } catch (e) { setErr(e.message); } };
  useEffect(() => { if (stack?.mode === "cloud") load(); return () => clearInterval(timer.current); }, [stack?.mode]);

  async function submit(enable) {
    setAsk(null); setRun({state: "running", log: "提交中…", steps: []});
    try { await api("/api/org", {enable, mode}); } catch (e) { return setRun({state: "failed", log: e.message, steps: []}); }
    // the setup runs asynchronously (it can take longer than an API request): follow its result, then the stack update
    let since = Date.now();
    timer.current = setInterval(async () => {
      try {
        const o = await api("/api/org"), t = o.lastTask || {};
        if (!t.code) return setRun(x => ({...x, log: "正在开启组织可信访问、Security Hub 委派管理员…"}));
        if (t.code >= 400) { clearInterval(timer.current); setSt(o); return setRun({state: "failed", log: t.error || "", steps: t.steps || []}); }
        if (t.state === "unchanged") { clearInterval(timer.current); setSt(o); return setRun({state: "succeeded", log: t.message || "", steps: t.steps || []}); }
        const s = await api("/api/apply/status");
        setRun({state: s.state === "running" || Date.now() - since < 15000 ? "running" : s.state, log: s.log, steps: t.steps || []});
        if (s.state !== "running" && Date.now() - since >= 15000) { clearInterval(timer.current); load(); }
      } catch (e) { setRun(x => ({...x, log: x.log + "\n" + e.message})); }
    }, 5000);
  }

  const header = <Header variant="h1" description="单账号：只管理部署所在的账号（各账号运维）。组织：在组织管理账号中部署后，可一键纳管组织内全部账号（安全管理员）。两种可以并存。">组织管理</Header>;
  if (stack && stack.mode !== "cloud") return <ContentLayout header={header}><Alert type="info">组织管理只能在托管控制台（deploy/deploy-console.sh）中开启。</Alert></ContentLayout>;
  if (!st) return <ContentLayout header={header}>{err ? <Alert type="error">{err}</Alert> : <Box textAlign="center"><Spinner size="large" /></Box>}</ContentLayout>;

  const busy = st.stackStatus?.endsWith("_IN_PROGRESS") || run?.state === "running";
  const canSwitch = st.isManagement && stack?.canUpdate && !busy;
  const action = st.enabled
    ? <SpaceBetween direction="horizontal" size="xs">
        <Button disabled={!canSwitch} onClick={() => { setMode(st.mode === "remediate" ? "monitor" : "remediate"); setAsk("mode"); }}>切换模式</Button>
        <Button disabled={!canSwitch} onClick={() => setAsk("disable")}>关闭组织管理</Button></SpaceBetween>
    : <Button variant="primary" disabled={!canSwitch} onClick={() => { setMode("monitor"); setAsk("enable"); }}
              disabledReason={!st.isManagement ? "只有组织管理账号可以开启" : !stack?.canUpdate ? "需要 SecLoopAdmin 组" : busy ? "栈正在更新" : undefined}>开启组织管理</Button>;
  const ss = st.stackSet;
  return <ContentLayout header={React.cloneElement(header, {actions: action})}>
    <SpaceBetween size="l">
      {err && <Alert type="error">{err}</Alert>}
      {!st.inOrganization && <Alert type="info">本账号不在 AWS Organizations 中，只能按单账号使用。</Alert>}
      {st.inOrganization && !st.isManagement && <Alert type="info">本账号是组织 {st.orgId} 的成员账号，当前为单账号模式（运维）。纳管全部账号需在组织管理账号 {st.managementAccount} 部署的控制台中开启。</Alert>}
      {run && <Alert type={run.state === "failed" ? "error" : run.state === "succeeded" ? "success" : "info"} header={run.state === "running" ? "正在更新栈…" : run.state === "succeeded" ? "完成" : "失败"}
                     dismissible={run.state !== "running"} onDismiss={() => setRun(null)}>
        {run.steps.length > 0 && <ul>{run.steps.map((x, i) => <li key={i}>{x}</li>)}</ul>}
        <Box variant="code"><pre style={{maxHeight: 220, overflow: "auto", margin: 0, whiteSpace: "pre-wrap"}}>{run.log}</pre></Box></Alert>}
      <Container header={<Header variant="h2">状态</Header>}>
        <KeyValuePairs columns={4} items={[
          {label: "管理范围", value: st.enabled ? <StatusIndicator type="success">组织（全部账号）</StatusIndicator> : <StatusIndicator type="stopped">单账号</StatusIndicator>},
          {label: "模式", value: st.enabled ? <StatusIndicator type={st.mode === "remediate" ? "warning" : "info"}>{modeName(st.mode)}</StatusIndicator> : "—"},
          {label: "组织 ID", value: st.orgId || "—"},
          {label: "账号数", value: st.accounts ? st.accounts.filter(a => a.status === "ACTIVE").length : "—"},
          {label: "Security Hub 委派管理员", value: st.securityHubAdmin ? (st.securityHubAdmin === stack?.account ? "本账号" : st.securityHubAdmin) : "未设置"},
          {label: "Security Hub 成员账号", value: st.securityHubMembers ?? "—"},
          {label: "成员账号部署（StackSet）", value: ss ? <SpaceBetween size="xxxs">{Object.entries(ss.byStatus).map(([k, n]) =>
              <StatusIndicator key={k} type={k === "SUCCEEDED" ? "success" : k === "FAILED" || k === "INOPERABLE" ? "error" : "in-progress"}>{k} {n}</StatusIndicator>)}
              {!ss.instances && <Muted>无成员账号实例（组织内只有管理账号时为 0）</Muted>}</SpaceBetween> : "未部署"},
        ]} />
      </Container>
      {ss?.failed?.length > 0 && <Alert type="error" header="部分成员账号部署失败">{ss.failed.map(f => <div key={f.account}>{f.account}：{f.reason}</div>)}</Alert>}
      {st.accounts && <Table variant="container" header={<Header variant="h2" counter={`(${st.accounts.length})`}>组织内账号</Header>} items={st.accounts}
        columnDefinitions={[{id: "id", header: "账号", cell: a => <Box variant="code">{a.id}</Box>}, {id: "n", header: "名称", cell: a => a.name},
          {id: "s", header: "状态", cell: a => <StatusIndicator type={a.status === "ACTIVE" ? "success" : "stopped"}>{a.status}</StatusIndicator>},
          {id: "r", header: "角色", cell: a => a.management ? "管理账号（本账号）" : st.enabled ? "成员（纳管）" : "成员"}]} />}
    </SpaceBetween>
    {ask && <Modal visible size="large" header={{enable: "开启组织管理", mode: "切换模式", disable: "关闭组织管理"}[ask]} onDismiss={() => setAsk(null)}
      footer={<Box float="right"><SpaceBetween direction="horizontal" size="xs"><Button variant="link" onClick={() => setAsk(null)}>取消</Button>
        <Button variant="primary" disabled={ask === "mode" && mode === st.mode} onClick={() => submit(ask !== "disable")}>
          {{enable: "确认开启", mode: `切换为${modeName(mode)}`, disable: "确认关闭"}[ask]}</Button></SpaceBetween></Box>}>
      {ask === "mode" ? <SpaceBetween size="m">
        <Box>当前：{modeName(st.mode)}。切换会更新本账号的栈，并通过 StackSet 更新每个成员账号。</Box>
        <Tiles value={mode} onChange={({detail}) => setMode(detail.value)} items={MODES} columns={2} />
        {mode === "monitor" ? <Alert type="info">切换为仅监测后，成员账号中的处置执行角色与 Runbook 会被删除；未完成的审批即使被批准也不会执行。</Alert>
          : <Alert type="warning">处置执行角色可作用于每个成员账号内的 IAM 用户、角色和 trail；需审批的处置仍需人工批准，自动执行的剧本会直接运行。</Alert>}
      </SpaceBetween> : ask === "enable" ? <SpaceBetween size="m">
        <Tiles value={mode} onChange={({detail}) => setMode(detail.value)} items={MODES} columns={2} />
        <Box>将在组织 {st.orgId} 的 {st.accounts?.length || 0} 个账号上开启 SecLoop，之后新加入的账号自动纳管：</Box>
        <ol>{ENABLE_STEPS.map((x, i) => <li key={i}>{x}</li>)}</ol>
        <Alert type="warning">
          <ul>
            <li>费用：Security Hub、AWS Config（每个账号）、Access Analyzer 未使用访问（按全组织的角色和用户数）会按账号计费。</li>
            {mode === "remediate" && <li>处置执行角色可作用于每个成员账号内的 IAM 用户、角色和 trail；需审批的处置仍需人工批准。</li>}
            <li>各账号运维自己部署的单账号版本照常运行，同一条发现可能两边都告警。</li>
            <li>DevOps Agent 调查成员账号事件，需要先在 Agent Space 中关联这些账号。</li>
          </ul>
        </Alert>
      </SpaceBetween> : <SpaceBetween size="m">
        <Box>将删除各成员账号中的 SecLoop 资源（StackSet）、组织事件总线，以及开启时由 SecLoop 创建的组织 trail 和组织级 Access Analyzer，恢复为单账号管理。</Box>
        <Alert type="warning">保留：组织 trail 的日志桶（含审计日志）、Security Hub 委派管理员与成员关系、组织可信访问、成员账号中的备份与 Config 桶。需要时用《配置命令手册》§12 的命令手动删除。</Alert>
      </SpaceBetween>}
    </Modal>}
  </ContentLayout>;
}
