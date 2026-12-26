// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React, {useEffect, useMemo, useRef, useState} from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import Box from "@cloudscape-design/components/box";
import Table from "@cloudscape-design/components/table";
import Select from "@cloudscape-design/components/select";
import Button from "@cloudscape-design/components/button";
import SegmentedControl from "@cloudscape-design/components/segmented-control";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Pagination from "@cloudscape-design/components/pagination";
import TextFilter from "@cloudscape-design/components/text-filter";
import Alert from "@cloudscape-design/components/alert";
import Spinner from "@cloudscape-design/components/spinner";
import {Muted, api, fmt} from "../common.jsx";

/* exposure level of an open security group (src/secloop/exposure.py level()) */
const LEVEL = {
  sensitive: ["error", "高：全部端口 / 管理或数据库端口，且有公网地址"],
  open: ["warning", "中：其他端口，或敏感端口但无公网地址"],
  web: ["info", "低：仅 80 / 443"],
  unattached: ["stopped", "未被资源使用"],
};
const LEVEL_ORDER = ["sensitive", "open", "web", "unattached"];
const PAGE = 20;

const Level = ({v}) => <StatusIndicator type={(LEVEL[v] || ["info"])[0]}>{(LEVEL[v] || [, v])[1]}</StatusIndicator>;
const addr = (r) => [r.publicIp, ...(r.ipv6 || [])].filter(Boolean).join(", ");

export default function Exposure({stack}) {
  const [data, setData] = useState(null), [err, setErr] = useState(""), [scan, setScan] = useState("");
  const [view, setView] = useState("groups"), [fa, setFa] = useState({value: "", label: "全部账号"}), [fl, setFl] = useState({value: "", label: "全部级别"});
  const [text, setText] = useState(""), [page, setPage] = useState(1);
  const timer = useRef(null);
  const load = async () => { setErr(""); try { setData(await api("/api/exposure")); } catch (e) { setErr(e.message); } };
  useEffect(() => { load(); return () => clearInterval(timer.current); }, []);

  async function startScan() {
    const before = data?.generated;
    setScan("running");
    try { await api("/api/exposure/scan", {}); } catch (e) { return setScan("失败：" + e.message); }
    let n = 0;
    timer.current = setInterval(async () => {   // the scan writes a new snapshot; stop when its timestamp changes (at most ~5 minutes)
      n += 1;
      try {
        const d = await api("/api/exposure");
        if (d.generated && d.generated !== before) { clearInterval(timer.current); setData(d); setScan(""); }
        else if (n > 30) { clearInterval(timer.current); setScan("扫描仍在进行，稍后点“刷新”"); }
      } catch (e) { clearInterval(timer.current); setScan("失败：" + e.message); }
    }, 10000);
  }

  const v = useMemo(() => {
    if (!data) return null;
    const q = text.trim().toLowerCase();
    const groups = (data.groups || []).filter(g => (!fa.value || g.account === fa.value) && (!fl.value || g.level === fl.value))
      .filter(g => !q || JSON.stringify([g.groupId, g.groupName, g.vpcId, g.rules.map(r => r.text), g.resources.map(r => [r.id, r.type, addr(r)])]).toLowerCase().includes(q))
      .sort((a, b) => LEVEL_ORDER.indexOf(a.level) - LEVEL_ORDER.indexOf(b.level) || b.resources.length - a.resources.length);
    const resources = groups.flatMap(g => g.resources.map(r => ({...r, group: g})));
    const all = data.groups || [];
    return {groups, resources, accounts: [...new Set(all.map(g => g.account))].sort(),
      tiles: [["对公网开放的安全组", all.length, `其中被资源使用 ${all.filter(g => g.resources.length).length} 个`],
              ["高风险安全组", all.filter(g => g.level === "sensitive").length, "全部 / 敏感端口，且有公网地址"],
              ["使用开放安全组的资源", all.reduce((n, g) => n + g.resources.length, 0), "按网卡计"],
              ["其中有公网地址", all.reduce((n, g) => n + g.resources.filter(r => addr(r)).length, 0), "公网 IPv4 或 IPv6"]]};
  }, [data, fa, fl, text]);

  const header = <Header variant="h1"
    description={data?.generated ? `最近扫描：${fmt(data.generated)} UTC · 区域 ${data.region} · ${(data.accounts || []).length} 个账号` : "安全组中来源为 0.0.0.0/0 或 ::/0 的入站规则，以及使用这些安全组的资源"}
    actions={<SpaceBetween direction="horizontal" size="xs">
      {v?.accounts?.length > 1 && <Select selectedOption={fa} onChange={({detail}) => { setFa(detail.selectedOption); setPage(1); }}
        options={[{value: "", label: "全部账号"}, ...v.accounts.map(a => ({value: a, label: a}))]} />}
      <Select selectedOption={fl} onChange={({detail}) => { setFl(detail.selectedOption); setPage(1); }}
        options={[{value: "", label: "全部级别"}, ...LEVEL_ORDER.map(k => ({value: k, label: LEVEL[k][1]}))]} />
      <Button iconName="refresh" onClick={load}>刷新</Button>
      {stack?.canUpdate && <Button variant="primary" loading={scan === "running"} onClick={startScan}>立即扫描</Button>}
    </SpaceBetween>}>公网暴露</Header>;
  if (!v) return <ContentLayout header={header}>{err ? <Alert type="error">加载失败：{err}</Alert> : <Box textAlign="center"><Spinner size="large" /></Box>}</ContentLayout>;

  const rows = view === "groups" ? v.groups : v.resources;
  const shown = rows.slice((page - 1) * PAGE, page * PAGE);
  const groupCols = [
    {id: "l", header: "级别", width: 230, cell: g => <Level v={g.level} />},
    {id: "a", header: "账号", cell: g => <Box variant="code">{g.account}</Box>},
    {id: "g", header: "安全组", cell: g => <SpaceBetween size="xxxs"><Box variant="code">{g.groupId}</Box><Muted>{g.groupName} · {g.vpcId}</Muted></SpaceBetween>},
    {id: "p", header: "对公网开放的入站", cell: g => <SpaceBetween size="xxxs">{g.rules.slice(0, 6).map((r, i) => <span key={i}>{r.text}</span>)}
      {g.rules.length > 6 && <Muted>另 {g.rules.length - 6} 条规则</Muted>}
      {g.services.length > 0 && <Muted>涉及：{g.services.slice(0, 8).join("、")}{g.services.length > 8 ? ` 等 ${g.services.length} 种服务` : ""}</Muted>}</SpaceBetween>},
    {id: "r", header: "使用它的资源", cell: g => g.resources.length ? <SpaceBetween size="xxxs">
      {g.resources.slice(0, 4).map((r, i) => <span key={i}>{r.type} <Box variant="code" display="inline">{r.id}</Box>{addr(r) ? ` · 公网 ${addr(r)}` : ""}</span>)}
      {g.resources.length > 4 && <Muted>另 {g.resources.length - 4} 个（切换到“按资源”查看）</Muted>}</SpaceBetween> : <Muted>无</Muted>},
  ];
  const resCols = [
    {id: "t", header: "资源类型", cell: r => r.type},
    {id: "i", header: "资源", cell: r => <SpaceBetween size="xxxs"><Box variant="code">{r.id}</Box>{r.description && <Muted>{r.description}</Muted>}</SpaceBetween>},
    {id: "ip", header: "公网地址", cell: r => addr(r) || <Muted>无（私网 {r.privateIp || "-"}）</Muted>},
    {id: "a", header: "账号", cell: r => <Box variant="code">{r.group.account}</Box>},
    {id: "g", header: "安全组", cell: r => <Box variant="code">{r.group.groupId}</Box>},
    {id: "p", header: "开放的入站", cell: r => r.group.rules.slice(0, 4).map(x => x.text).join("；") + (r.group.rules.length > 4 ? ` 等 ${r.group.rules.length} 条` : "")},
    {id: "l", header: "级别", cell: r => <Level v={r.group.level} />},
  ];
  return <ContentLayout header={header}>
    <SpaceBetween size="l">
      {err && <Alert type="error">刷新失败：{err}</Alert>}
      {scan && scan !== "running" && <Alert type="warning" dismissible onDismiss={() => setScan("")}>{scan}</Alert>}
      {!data.generated && <Alert type="info">还没有扫描结果：扫描器按“信号来源”页设置的间隔运行（默认每 6 小时）{stack?.canUpdate ? "，也可以点“立即扫描”" : ""}。</Alert>}
      {Object.entries(data.failed || {}).map(([a, e]) => <Alert key={a} type="warning">账号 {a} 扫描失败：{e}</Alert>)}
      <Container><ColumnLayout columns={4} variant="text-grid">
        {v.tiles.map(([k, n, s]) => <div key={k}><Box variant="awsui-key-label">{k}</Box><Box variant="awsui-value-large">{n}</Box><Muted>{s}</Muted></div>)}
      </ColumnLayout></Container>
      <Table variant="container" items={shown} columnDefinitions={view === "groups" ? groupCols : resCols} wrapLines
        header={<Header variant="h2" counter={`(${rows.length})`}
          description="资源由网卡识别（EC2、负载均衡器、RDS、Lambda、ECS、EFS、NAT 网关等）；只扫描 SecLoop 所在区域。新增规则的实时告警见 CloudTrail 规则“安全组对 0.0.0.0/0 开放”。"
          actions={<SegmentedControl selectedId={view} onChange={({detail}) => { setView(detail.selectedId); setPage(1); }}
            options={[{id: "groups", text: "按安全组"}, {id: "resources", text: "按资源"}]} />}>
          {view === "groups" ? "对公网开放的安全组" : "使用开放安全组的资源"}</Header>}
        filter={<TextFilter filteringText={text} filteringPlaceholder="按安全组、资源 ID、端口、IP 过滤" onChange={({detail}) => { setText(detail.filteringText); setPage(1); }} />}
        pagination={<Pagination currentPageIndex={page} pagesCount={Math.max(1, Math.ceil(rows.length / PAGE))} onChange={({detail}) => setPage(detail.currentPageIndex)} />}
        empty={<Muted>{data.generated ? "没有匹配的安全组" : "暂无数据"}</Muted>} />
    </SpaceBetween>
  </ContentLayout>;
}
