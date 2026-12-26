// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React, {useCallback, useEffect, useRef, useState} from "react";
import AppLayout from "@cloudscape-design/components/app-layout";
import SideNavigation from "@cloudscape-design/components/side-navigation";
import TopNavigation from "@cloudscape-design/components/top-navigation";
import Flashbar from "@cloudscape-design/components/flashbar";
import Button from "@cloudscape-design/components/button";
import Modal from "@cloudscape-design/components/modal";
import Box from "@cloudscape-design/components/box";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Alert from "@cloudscape-design/components/alert";
import Checkbox from "@cloudscape-design/components/checkbox";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Spinner from "@cloudscape-design/components/spinner";
import {M, api, Auth} from "./common.jsx";
import Sources from "./pages/Sources.jsx";
import Analysis from "./pages/Analysis.jsx";
import Risk from "./pages/Risk.jsx";
import Alerting from "./pages/Alerting.jsx";
import Remediation from "./pages/Remediation.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Organization from "./pages/Organization.jsx";
import Exposure from "./pages/Exposure.jsx";

const PAGES = {
  "/dashboard": ["看板", Dashboard], "/exposure": ["公网暴露", Exposure], "/organization": ["组织管理", Organization], "/sources": ["信号来源", Sources], "/analysis": ["研判与 DevOps Agent", Analysis],
  "/risk": ["风险等级", Risk], "/alerting": ["告警", Alerting], "/remediation": ["处置方式", Remediation],
};
const route = () => (location.hash.replace(/^#/, "") in PAGES ? location.hash.replace(/^#/, "") : "/dashboard");

/* this month's cost of the services SecLoop uses (Cost Explorer: month to date + forecast) */
function CostBox({cost}) {
  const usd = (v) => "$" + Number(v || 0).toFixed(2);
  if (!cost) return <Box><Spinner /> 正在读取当月费用（Cost Explorer）…</Box>;
  if (cost.error) return <Alert type="info" header="当月费用">{cost.error}</Alert>;
  return <Alert type="info" header={`当月费用（${cost.period}，美元）：截至今天 ${usd(cost.monthToDate)} · 本月剩余预测 ${usd(cost.forecast)} · 全月约 ${usd(cost.estimatedMonth)}`}>
    <SpaceBetween size="xxs">
      <Box>{(cost.byService || []).slice(0, 8).map(x => `${x.service} ${usd(x.amount)}`).join(" · ") || "本月尚无费用数据"}</Box>
      {(cost.notes || []).map((n, i) => <Box key={i} color="text-body-secondary" fontSize="body-s">{n}</Box>)}
    </SpaceBetween></Alert>;
}

export default function App() {
  const [path, setPath] = useState(route());
  const [cfg, setCfg] = useState(() => M.defaults());
  const [stack, setStack] = useState(null);          // /api/status
  const [loadErr, setLoadErr] = useState("");
  const [dirty, setDirty] = useState(false);
  const [flash, setFlash] = useState([]);
  const [apply, setApply] = useState(null);          // update dialog state
  const timer = useRef(null);

  useEffect(() => { const f = () => setPath(route()); window.addEventListener("hashchange", f); return () => window.removeEventListener("hashchange", f); }, []);
  const load = useCallback(async () => {
    try { setCfg(M.merge(M.defaults(), await api("/api/config"))); setDirty(false); setLoadErr(""); }
    catch (e) { setLoadErr("加载当前栈配置失败：" + e.message); }
  }, []);
  useEffect(() => {
    (async () => {
      try {
        const s = await api("/api/status"); setStack({...s, canUpdate: s.mode === "server" ? true : s.canUpdate});
        if (!s.scopedAccounts) await load();   // account-scoped read-only users only see the dashboard
      }
      catch (e) { setLoadErr("无法连接控制台服务：" + e.message); }
    })();
    return () => clearInterval(timer.current);
  }, [load]);

  /* every page edits through this: clone, change, mark dirty */
  const edit = useCallback((fn) => { setCfg(c => { const n = structuredClone(c); fn(n); return n; }); setDirty(true); }, []);
  const busy = stack?.stackStatus?.endsWith("_IN_PROGRESS");

  async function startApply() {
    const v = M.validate(cfg);
    const st = {phase: "check", errors: v.filter(x => x[0] === "err").map(x => x[1]), warnings: v.filter(x => x[0] === "warn").map(x => x[1]), ok: [], enable: [], confirm: false, log: ""};
    setApply(st);
    api("/api/cost").then(c => setApply(a => a && ({...a, cost: c}))).catch(e => setApply(a => a && ({...a, cost: {error: e.message}})));
    if (st.errors.length || stack.mode !== "server") return setApply(a => ({...st, cost: a?.cost, phase: "confirm"}));
    try {   // local server: read-only prerequisite check
      const p = await api("/api/preflight", {config: cfg});
      setApply(a => ({...st, cost: a?.cost, phase: "confirm", ok: p.ok || [], enable: p.enable || [], errors: [...st.errors, ...(p.errors || [])], warnings: [...st.warnings, ...(p.warnings || [])]}));
    } catch (e) { setApply(a => ({...st, cost: a?.cost, phase: "confirm", errors: [...st.errors, "前置条件检查失败：" + e.message]})); }
  }
  async function submit() {
    setApply(a => ({...a, phase: "running", log: "提交中…"}));
    let r;
    try { r = await api("/api/apply", {config: cfg, confirmEnable: apply.enable.length > 0}); }
    catch (e) { return setApply(a => ({...a, phase: "done", ok2: false, log: "提交失败：" + e.message})); }
    if (r.state === "unchanged") return setApply(a => ({...a, phase: "done", ok2: true, log: r.message}));
    setStack(s => ({...s, stackStatus: "UPDATE_IN_PROGRESS"}));
    timer.current = setInterval(async () => {
      try {
        const s = await api("/api/apply/status");
        setApply(a => ({...a, log: s.log}));
        if (s.state !== "running") {
          clearInterval(timer.current);
          const st = await api("/api/status"); setStack(x => ({...x, stackStatus: st.stackStatus}));
          setApply(a => ({...a, phase: "done", ok2: s.state === "succeeded"}));
          if (s.state === "succeeded") { await load(); setFlash([{type: "success", content: `栈 ${stack.stack} 已更新`, dismissible: true, onDismiss: () => setFlash([]), id: "ok"}]); }
        }
      } catch (e) { setApply(a => ({...a, log: a.log + "\n状态查询失败：" + e.message})); }
    }, 5000);
  }

  const updateBtn = ["/dashboard", "/organization", "/exposure"].includes(path) ? null :
    <Button variant="primary" onClick={startApply} disabled={!stack?.canUpdate || busy}
            disabledReason={!stack ? "通过托管控制台或本地服务打开后可用" : !stack.canUpdate ? "只读用户（SecLoopViewer）不能更新" : busy ? "栈正在更新" : undefined}>更新</Button>;
  const scoped = !!stack?.scopedAccounts;
  const [, Page] = PAGES[scoped && path !== "/exposure" ? "/dashboard" : path];   // account-scoped viewers: the two dashboards only
  const nav = scoped ? [{type: "link", text: "看板", href: "#/dashboard"}, {type: "link", text: "公网暴露", href: "#/exposure"},
                        {type: "section", text: "可见账号（只读）", items: stack.scopedAccounts.map(a => ({type: "link", text: a, href: "#/dashboard"}))}] :
    [{type: "link", text: "看板", href: "#/dashboard"}, {type: "link", text: "公网暴露", href: "#/exposure"}, {type: "link", text: "组织管理", href: "#/organization"}, {type: "divider"},
    {type: "section", text: "汇聚", items: [{type: "link", text: "信号来源", href: "#/sources"}]},
    {type: "section", text: "研判", items: [{type: "link", text: "研判与 DevOps Agent", href: "#/analysis"}, {type: "link", text: "风险等级", href: "#/risk"}]},
    {type: "section", text: "分派与处置", items: [{type: "link", text: "告警", href: "#/alerting"}, {type: "link", text: "处置方式", href: "#/remediation"}]}];
  const notes = [...flash,
    ...(loadErr ? [{type: "error", content: loadErr, id: "err"}] : []),
    ...(dirty && !["/dashboard", "/organization", "/exposure"].includes(path) ? [{type: "info", content: "有未提交的修改。点“更新”后生效。", id: "dirty",
        action: <Button onClick={() => { if (confirm("放弃未提交的修改，重新加载当前栈的配置？")) load(); }}>放弃修改</Button>}] : [])];

  return <>
    <div id="top-nav" style={{position: "sticky", top: 0, zIndex: 1002}}>
      <TopNavigation identity={{href: "#/dashboard", title: "AI 安全闭环"}}
        utilities={[
          ...(stack ? [{type: "button", text: `${stack.account} · ${stack.region} · ${stack.stack}`, disableUtilityCollapse: false}] : []),
          ...(stack ? [{type: "button", text: busy ? "栈更新中" : stack.stackStatus, iconName: busy ? "status-in-progress" : "status-positive"}] : []),
          ...(Auth.enabled && stack ? [{type: "menu-dropdown", text: stack.caller, iconName: "user-profile", items: [{id: "out", text: "退出"}],
                                       onItemClick: () => Auth.logout()}] : []),
        ]} />
    </div>
    <AppLayout headerSelector="#top-nav" toolsHide navigation={
        <SideNavigation activeHref={"#" + path} items={nav} onFollow={(e) => { e.preventDefault(); location.hash = e.detail.href; }} />}
      notifications={<Flashbar items={notes} />}
      content={<Page cfg={cfg} edit={edit} stack={stack} updateBtn={updateBtn} />} />
    {apply && <Modal visible header={`更新 CloudFormation 栈 ${stack?.stack || ""}`} size="large" onDismiss={() => apply.phase !== "running" && setApply(null)}
      footer={<Box float="right"><SpaceBetween direction="horizontal" size="xs">
        {apply.phase !== "running" && <Button variant="link" onClick={() => setApply(null)}>{apply.phase === "done" ? "关闭" : "取消"}</Button>}
        {apply.phase === "confirm" && !apply.errors.length &&
          <Button variant="primary" disabled={apply.enable.length > 0 && !apply.confirm} onClick={submit}>确认更新</Button>}
      </SpaceBetween></Box>}>
      <SpaceBetween size="m">
        {apply.phase === "check" && <Box><Spinner /> 正在检查前置条件（只读）…</Box>}
        {apply.errors.map((m, i) => <Alert key={"e" + i} type="error">{m}</Alert>)}
        {apply.phase !== "check" && !apply.errors.length && <>
          {apply.ok.map((m, i) => <StatusIndicator key={"o" + i} type="success">{m}</StatusIndicator>)}
          {apply.warnings.map((m, i) => <Alert key={"w" + i} type="warning">{m}</Alert>)}
          {apply.enable.length > 0 && <Alert type="warning" header="将由栈开启以下服务（可能产生费用）">
            <ul>{apply.enable.map((m, i) => <li key={i}>{m}</li>)}</ul>
            <Checkbox checked={apply.confirm} onChange={({detail}) => setApply(a => ({...a, confirm: detail.checked}))}>我确认开启以上服务</Checkbox></Alert>}
          <CostBox cost={apply.cost} />
          <Box color="text-body-secondary">用页面上的全部配置更新栈 {stack?.stack}{stack?.mode === "cloud" ? "（由控制台的 CloudFormation 服务角色执行；前置条件保持部署时的状态）" : "（使用运行 console-server.py 的 AWS 凭证）"}，通常需要 3–10 分钟。</Box>
        </>}
        {(apply.phase === "running" || apply.phase === "done") && <>
          <StatusIndicator type={apply.phase === "running" ? "in-progress" : apply.ok2 ? "success" : "error"}>
            {apply.phase === "running" ? "更新中" : apply.ok2 ? "完成" : "失败"}</StatusIndicator>
          <Box variant="code"><pre style={{maxHeight: 280, overflow: "auto", margin: 0, whiteSpace: "pre-wrap"}}>{apply.log}</pre></Box>
        </>}
      </SpaceBetween>
    </Modal>}
  </>;
}
