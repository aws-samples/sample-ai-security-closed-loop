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
import Checkbox from "@cloudscape-design/components/checkbox";
import {api, Muted} from "../common.jsx";

/* access mode for the organization: what SecLoop may do in member accounts */
const MODES = [
  {value: "monitor", label: "仅监测（Monitor）", description: "汇聚所有账号的发现、告警、DevOps Agent 调查，并在告警中给出处置建议（可直接执行的命令）；不在任何账号执行 Runbook。成员账号中不部署处置执行角色和 Runbook。"},
  {value: "remediate", label: "监测与处置（Remediate）", description: "在仅监测的基础上，按处置剧本在发现所在账号执行 Runbook（自动或审批后）。成员账号中部署处置执行角色与 SecLoopOrg-* Runbook。"},
];
const modeName = (m) => (MODES.find(x => x.value === m) || MODES[0]).label;

const SCOPES = [
  {value: "all", label: "全部账号", description: "纳管组织内所有账号，之后新加入的账号自动纳管。"},
  {value: "selected", label: "选定账号", description: "只纳管下面勾选的账号；新账号不会自动纳管。其他账号的事件和发现被忽略。"},
];
const scopeName = (s) => (SCOPES.find(x => x.value === s) || SCOPES[0]).label;

const DEPLOY = {
  delegated: "独立安全账号（委派管理员）",
  management: "组织管理账号",
};
const STEPS = {
  delegated: [
    "检查管理账号已完成的授权：StackSets 可信访问，本账号为 Security Hub、StackSets（以及按需 Access Analyzer、CloudTrail）的委派管理员",
    "把纳管范围内的账号加入 Security Hub（全部账号时新账号自动开启）",
    "创建组织级 Access Analyzer、组织 CloudTrail trail（已存在的跳过）",
    "以委派管理员身份用 StackSet 在纳管账号部署：成员角色、CloudTrail 事件转发规则、AWS Config 记录器（仅 IAM 资源，已有时不动）；监测与处置模式另外部署处置执行角色与 Runbook。本账号由主栈覆盖，不部署成员资源",
    "本账号新增组织事件总线；采集、研判、看板只处理纳管范围内的账号",
  ],
  management: [
    "开启 CloudFormation StackSets、Access Analyzer、Security Hub 的组织可信访问（已开启的跳过）",
    "把本账号设为 Security Hub 委派管理员，纳管账号加入 Security Hub",
    "创建组织级 Access Analyzer、组织 CloudTrail trail（已存在的跳过）",
    "用 StackSet 在纳管的成员账号部署成员资源；监测与处置模式另外部署处置执行角色与 Runbook",
    "本账号新增组织事件总线；采集、研判、看板只处理纳管范围内的账号",
  ],
};

/* account picker: this account is always managed; the management account can only be covered through Security Hub */
function AccountPicker({st, value, onChange}) {
  const rows = (st.accounts || []).filter(a => a.status === "ACTIVE");
  const sel = rows.filter(a => a.self || value.includes(a.id));
  return <Table variant="embedded" items={rows} trackBy="id" selectionType="multi" selectedItems={sel}
    isItemDisabled={a => a.self}
    onSelectionChange={({detail}) => onChange(detail.selectedItems.filter(a => !a.self).map(a => a.id))}
    header={<Header variant="h3" counter={`(${sel.length}/${rows.length})`}>纳管的账号</Header>}
    columnDefinitions={[{id: "id", header: "账号", cell: a => <Box variant="code">{a.id}</Box>}, {id: "n", header: "名称", cell: a => a.name},
      {id: "r", header: "说明", cell: a => a.self ? "本账号（始终纳管）" : a.management ? "管理账号：只汇聚其 Security Hub 发现（StackSet 不能部署到管理账号）" : ""}]} />;
}

export default function Organization({stack}) {
  const [st, setSt] = useState(null), [err, setErr] = useState(""), [ask, setAsk] = useState(null), [run, setRun] = useState(null);
  const [mode, setMode] = useState("monitor"), [scope, setScope] = useState("all"), [picked, setPicked] = useState([]);
  const [removeMembers, setRemoveMembers] = useState(false);
  const [std, setStd] = useState(null);   // Security Hub standards of the managed accounts: null | {loading} | {accounts} | {error}
  const stdTimer = useRef(null);
  /* the check runs asynchronously (large organizations take longer than an API request): start it, then poll for a result
     newer than the request (at most ~5 minutes) */
  const checkStd = async (enable) => {
    clearInterval(stdTimer.current);
    setStd({loading: true});
    let req;
    try { req = await (enable ? api("/api/org/standards", {accounts: enable}) : api("/api/org/standards/check", {})); }
    catch (e) { return setStd({error: e.message}); }
    let n = 0;
    stdTimer.current = setInterval(async () => {
      n += 1;
      try {
        const r = await api("/api/org/standards");
        if (r.generated && r.requested >= req.requested) { clearInterval(stdTimer.current); setStd(r); }
        else if (n > 60) { clearInterval(stdTimer.current); setStd({error: "检查仍在进行，稍后再点“检查”查看结果"}); }
      } catch (e) { clearInterval(stdTimer.current); setStd({error: e.message}); }
    }, 5000);
  };
  useEffect(() => () => clearInterval(stdTimer.current), []);
  const timer = useRef(null);
  const load = async () => { setErr(""); try { setSt(await api("/api/org")); } catch (e) { setErr(e.message); } };
  useEffect(() => { if (stack?.mode === "cloud") load(); return () => clearInterval(timer.current); }, [stack?.mode]);

  async function submit(enable) {
    setAsk(null); setRun({state: "running", log: "提交中…", steps: []});
    try { await api("/api/org", enable ? {enable, mode, scope, accounts: scope === "selected" ? picked : []} : {enable, removeMembers}); }
    catch (e) { return setRun({state: "failed", log: e.message, steps: []}); }
    // the setup runs asynchronously (it can take longer than an API request): follow its result, then the stack update
    let since = Date.now();
    timer.current = setInterval(async () => {
      try {
        const o = await api("/api/org"), t = o.lastTask || {};
        if (!t.code) return setRun(x => ({...x, log: "正在检查授权、配置 Security Hub…"}));
        if (t.code >= 400) { clearInterval(timer.current); setSt(o); return setRun({state: "failed", log: t.error || "", steps: t.steps || []}); }
        if (t.state === "unchanged") { clearInterval(timer.current); setSt(o); return setRun({state: "succeeded", log: t.message || "", steps: t.steps || []}); }
        const s = await api("/api/apply/status");
        setRun({state: s.state === "running" || Date.now() - since < 15000 ? "running" : s.state, log: s.log, steps: t.steps || []});
        if (s.state !== "running" && Date.now() - since >= 15000) { clearInterval(timer.current); load(); }
      } catch (e) { setRun(x => ({...x, log: x.log + "\n" + e.message})); }
    }, 5000);
  }

  const header = <Header variant="h1" description="推荐做法：在独立的安全账号部署 SecLoop，由组织管理账号把它注册为委派管理员；信号汇聚到安全账号，可选择纳管全部账号或指定账号。单账号版本可在各账号并存。">组织管理</Header>;
  if (stack && stack.mode !== "cloud") return <ContentLayout header={header}><Alert type="info">组织管理只能在托管控制台（deploy/deploy-console.sh）中开启。</Alert></ContentLayout>;
  if (!st) return <ContentLayout header={header}>{err ? <Alert type="error">{err}</Alert> : <Box textAlign="center"><Spinner size="large" /></Box>}</ContentLayout>;

  const busy = st.stackStatus?.endsWith("_IN_PROGRESS") || run?.state === "running";
  const ready = !!st.deployment;
  const canSwitch = ready && stack?.canUpdate && !busy;
  const why = !ready ? "本账号还不是组织管理账号或委派管理员" : !stack?.canUpdate ? "需要 SecLoopAdmin 组" : busy ? "栈正在更新" : undefined;
  const openScope = () => { setMode(st.mode); setScope(st.scope || "all"); setPicked(st.selected || []); setAsk("scope"); };
  const action = st.enabled
    ? <SpaceBetween direction="horizontal" size="xs">
        <Button disabled={!canSwitch} disabledReason={why} onClick={openScope}>管理范围</Button>
        <Button disabled={!canSwitch} disabledReason={why} onClick={() => { setMode(st.mode === "remediate" ? "monitor" : "remediate"); setScope(st.scope || "all"); setPicked(st.selected || []); setAsk("mode"); }}>切换模式</Button>
        <Button disabled={!canSwitch} disabledReason={why} onClick={() => { setRemoveMembers(false); setAsk("disable"); }}>关闭组织管理</Button></SpaceBetween>
    : <Button variant="primary" disabled={!canSwitch} disabledReason={why}
              onClick={() => { setMode("monitor"); setScope("all"); setPicked([]); setAsk("enable"); }}>开启组织管理</Button>;
  const scopeOk = scope === "all" || picked.length > 0;
  const ss = st.stackSet;
  return <ContentLayout header={React.cloneElement(header, {actions: action})}>
    <SpaceBetween size="l">
      {err && <Alert type="error">{err}</Alert>}
      {!st.inOrganization && <Alert type="info">本账号不在 AWS Organizations 中，只能按单账号使用。</Alert>}
      {st.inOrganization && st.isManagement && <Alert type="info" header="建议改用独立安全账号">当前部署在组织管理账号。按最佳实践，管理账号只做授权，安全工具放在独立的安全账号：在安全账号部署 SecLoop，再在本账号运行 <Box variant="code">deploy/org-bootstrap.sh &lt;安全账号 ID&gt;</Box>。</Alert>}
      {st.inOrganization && !st.isManagement && !ready && <Alert type="warning" header="本账号还没有被授权为安全账号">
        本账号是组织 {st.orgId} 的成员账号，当前只管理本账号。要作为安全账号纳管组织内的账号，请在组织管理账号 {st.managementAccount} 运行：
        <Box variant="code"><pre style={{margin: "8px 0", whiteSpace: "pre-wrap"}}>{st.bootstrapCommand}</pre></Box>
        缺少的委派：{(st.missingDelegations || []).join("、")}</Alert>}
      {run && <Alert type={run.state === "failed" ? "error" : run.state === "succeeded" ? "success" : "info"} header={run.state === "running" ? "正在更新栈…" : run.state === "succeeded" ? "完成" : "失败"}
                     dismissible={run.state !== "running"} onDismiss={() => setRun(null)}>
        {run.steps.length > 0 && <ul>{run.steps.map((x, i) => <li key={i}>{x}</li>)}</ul>}
        <Box variant="code"><pre style={{maxHeight: 220, overflow: "auto", margin: 0, whiteSpace: "pre-wrap"}}>{run.log}</pre></Box></Alert>}
      <Container header={<Header variant="h2">状态</Header>}>
        <KeyValuePairs columns={4} items={[
          {label: "部署方式", value: st.deployment ? DEPLOY[st.deployment] : st.inOrganization ? "成员账号（未授权）" : "—"},
          {label: "管理范围", value: st.enabled ? <StatusIndicator type="success">{st.scope === "selected" ? `选定账号（${(st.selected || []).length + 1} 个，含本账号）` : "组织（全部账号）"}</StatusIndicator> : <StatusIndicator type="stopped">单账号</StatusIndicator>},
          {label: "模式", value: st.enabled ? <StatusIndicator type={st.mode === "remediate" ? "warning" : "info"}>{modeName(st.mode)}</StatusIndicator> : "—"},
          {label: "组织 ID", value: st.orgId || "—"},
          {label: "账号数", value: st.accounts ? st.accounts.filter(a => a.status === "ACTIVE").length : "—"},
          {label: "Security Hub 委派管理员", value: st.securityHubAdmin ? (st.securityHubAdmin === stack?.account ? "本账号" : st.securityHubAdmin) : "未设置"},
          {label: "Security Hub 成员账号", value: st.securityHubMembers ?? "—"},
          {label: "成员账号部署（StackSet）", value: ss ? <SpaceBetween size="xxxs">{Object.entries(ss.byStatus).map(([k, n]) =>
              <StatusIndicator key={k} type={k === "SUCCEEDED" ? "success" : k === "FAILED" || k === "INOPERABLE" ? "error" : "in-progress"}>{k} {n}</StatusIndicator>)}
              {!ss.instances && <Muted>无成员账号实例</Muted>}</SpaceBetween> : "未部署"},
        ]} />
      </Container>
      {ss?.failed?.length > 0 && <Alert type="error" header="部分成员账号部署失败">{ss.failed.map(f => <div key={f.account}>{f.account}：{f.reason}</div>)}</Alert>}
      {st.enabled && (() => {
        const rows = std?.accounts || [], missing = rows.filter(r => !r.error && !r.standards.length).map(r => r.account);
        return <Table variant="container" items={rows} loading={!!std?.loading} loadingText="正在读取各账号的安全标准…"
          header={<Header variant="h2" description="IAM.x 控制项需要账号启用安全标准。加入 Security Hub 的已有账号不一定自动启用默认标准（只有自动开启的新账号会）。"
            actions={<SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => checkStd()} loading={!!std?.loading}>检查</Button>
              {stack?.canUpdate && <Button variant="primary" disabled={!missing.length || busy} onClick={() => setAsk("standards")}>为 {missing.length} 个账号开启 FSBP</Button>}
            </SpaceBetween>}>纳管账号的 Security Hub 安全标准</Header>}
          empty={std?.error ? <Alert type="error">{std.error}</Alert> : <Muted>点“检查”读取各纳管账号（经 secloop-org-member 角色）</Muted>}
          columnDefinitions={[{id: "a", header: "账号", cell: r => <Box variant="code">{r.account}</Box>},
            {id: "s", header: "已启用标准", cell: r => r.standards.join("、") || "—"},
            {id: "t", header: "状态", cell: r => r.error ? <StatusIndicator type="warning">{r.error}</StatusIndicator>
              : r.enabled ? <StatusIndicator type="success">已开启 FSBP</StatusIndicator>
              : r.standards.length ? <StatusIndicator type="success">正常</StatusIndicator> : <StatusIndicator type="error">没有安全标准：不产生 IAM.x 控制项发现</StatusIndicator>}]} />;
      })()}
      {st.accounts && <Table variant="container" header={<Header variant="h2" counter={`(${st.accounts.length})`}>组织内账号</Header>} items={st.accounts}
        columnDefinitions={[{id: "id", header: "账号", cell: a => <Box variant="code">{a.id}</Box>}, {id: "n", header: "名称", cell: a => a.name},
          {id: "s", header: "状态", cell: a => <StatusIndicator type={a.status === "ACTIVE" ? "success" : "stopped"}>{a.status}</StatusIndicator>},
          {id: "r", header: "角色", cell: a => {
            const managed = st.enabled && (a.self || st.scope !== "selected" || (st.selected || []).includes(a.id));
            const role = a.self ? (a.management ? "管理账号（本账号）" : "安全账号（本账号）") : a.management ? "管理账号" : "成员";
            return <SpaceBetween direction="horizontal" size="xs"><span>{role}</span>{st.enabled && <StatusIndicator type={managed ? "success" : "stopped"}>{managed ? "纳管" : "未纳管"}</StatusIndicator>}</SpaceBetween>;
          }}]} />}
    </SpaceBetween>
    {ask === "standards" && <Modal visible header="开启 FSBP 安全标准" onDismiss={() => setAsk(null)}
      footer={<Box float="right"><SpaceBetween direction="horizontal" size="xs"><Button variant="link" onClick={() => setAsk(null)}>取消</Button>
        <Button variant="primary" onClick={() => { const m = (std?.accounts || []).filter(r => !r.error && !r.standards.length).map(r => r.account); setAsk(null); checkStd(m); }}>确认开启</Button></SpaceBetween></Box>}>
      <SpaceBetween size="m">
        <Box>将在以下没有任何安全标准的纳管账号中开启 AWS 基础安全最佳实践（FSBP）标准：</Box>
        <Box variant="code">{(std?.accounts || []).filter(r => !r.error && !r.standards.length).map(r => r.account).join(", ")}</Box>
        <Alert type="warning">费用：Security Hub 按每个账号的安全检查次数计费（检查数取决于账号中 AWS Config 记录的资源）。已有标准的账号不改动。</Alert>
      </SpaceBetween></Modal>}
    {ask && ask !== "standards" && <Modal visible size="large" header={{enable: "开启组织管理", mode: "切换模式", scope: "管理范围", disable: "关闭组织管理"}[ask]} onDismiss={() => setAsk(null)}
      footer={<Box float="right"><SpaceBetween direction="horizontal" size="xs"><Button variant="link" onClick={() => setAsk(null)}>取消</Button>
        <Button variant="primary" disabled={(ask === "mode" && mode === st.mode) || ((ask === "enable" || ask === "scope") && !scopeOk)} onClick={() => submit(ask !== "disable")}>
          {{enable: "确认开启", mode: `切换为${modeName(mode)}`, scope: "更新管理范围", disable: "确认关闭"}[ask]}</Button></SpaceBetween></Box>}>
      {ask === "mode" ? <SpaceBetween size="m">
        <Box>当前：{modeName(st.mode)}。切换会更新本账号的栈，并通过 StackSet 更新每个纳管账号。</Box>
        <Tiles value={mode} onChange={({detail}) => setMode(detail.value)} items={MODES} columns={2} />
        {mode === "monitor" ? <Alert type="info">切换为仅监测后，纳管账号中的处置执行角色与 Runbook 会被删除；未完成的审批即使被批准也不会执行。</Alert>
          : <Alert type="warning">处置执行角色可作用于每个纳管账号内的 IAM 用户、角色和 trail；需审批的处置仍需人工批准，自动执行的剧本会直接运行。</Alert>}
      </SpaceBetween> : ask === "enable" || ask === "scope" ? <SpaceBetween size="m">
        {ask === "enable" && <Tiles value={mode} onChange={({detail}) => setMode(detail.value)} items={MODES} columns={2} />}
        <Tiles value={scope} onChange={({detail}) => setScope(detail.value)} items={SCOPES} columns={2} />
        {scope === "selected" && <AccountPicker st={st} value={picked} onChange={setPicked} />}
        {scope === "selected" && !picked.length && <Alert type="warning">请至少选择一个要纳管的账号。</Alert>}
        {ask === "enable" ? <>
          <Box>部署方式：{DEPLOY[st.deployment]}。将执行：</Box>
          <ol>{(STEPS[st.deployment] || []).map((x, i) => <li key={i}>{x}</li>)}</ol>
          <Alert type="warning">
            <ul>
              <li>费用：Security Hub、AWS Config（每个纳管账号）、Access Analyzer 未使用访问（按全组织的角色和用户数）会按账号计费。</li>
              {mode === "remediate" && <li>处置执行角色可作用于每个纳管账号内的 IAM 用户、角色和 trail；需审批的处置仍需人工批准。</li>}
              <li>各账号运维自己部署的单账号版本照常运行，同一条发现可能两边都告警。</li>
              <li>DevOps Agent 调查纳管账号的事件，需要先在 Agent Space 中关联这些账号。</li>
            </ul>
          </Alert></> : <Alert type="info">
            更新后，StackSet 在新纳入的账号部署成员资源，从移出的账号删除；移出账号的事件和发现不再处理。Security Hub 成员关系不变。</Alert>}
      </SpaceBetween> : <SpaceBetween size="m">
        <Box>将删除各纳管账号中的 SecLoop 资源（StackSet）、组织事件总线，以及开启时由 SecLoop 创建的组织 trail 和组织级 Access Analyzer，恢复为单账号管理。</Box>
        <Checkbox checked={removeMembers} onChange={({detail}) => setRemoveMembers(detail.checked)}
          description={st.scope === "selected" ? "移除所选纳管账号与本账号的 Security Hub、GuardDuty 成员关系（发现不再汇聚到本账号）。" : "移除所有成员账号与本账号的 Security Hub、GuardDuty 成员关系（发现不再汇聚到本账号），并关闭新账号自动开启。"}>
          同时移除 Security Hub / GuardDuty 成员关系</Checkbox>
        <Alert type="warning">
          <ul>
            <li>成员账号中的 Security Hub 和 GuardDuty <b>不会被关闭，仍会在这些账号计费</b>{removeMembers ? "；移除成员关系后，由各账号自行关闭" : "；成员关系也保留，发现继续汇聚到本账号"}。关闭命令见《配置命令手册》§12。</li>
            <li>保留：组织 trail 的日志桶（含审计日志）、组织可信访问与委派管理员注册、成员账号中的备份与 Config 桶。</li>
          </ul></Alert>
      </SpaceBetween>}
    </Modal>}
  </ContentLayout>;
}
