// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React, {useEffect, useMemo, useState} from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import Grid from "@cloudscape-design/components/grid";
import Box from "@cloudscape-design/components/box";
import BarChart from "@cloudscape-design/components/bar-chart";
import Table from "@cloudscape-design/components/table";
import Select from "@cloudscape-design/components/select";
import Button from "@cloudscape-design/components/button";
import SegmentedControl from "@cloudscape-design/components/segmented-control";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Pagination from "@cloudscape-design/components/pagination";
import Alert from "@cloudscape-design/components/alert";
import Spinner from "@cloudscape-design/components/spinner";
import {LV, LabelBadge, Muted, api, fmt, ruleName} from "../common.jsx";

const SRC = {secloop: "闭环检测（CloudTrail 规则 / 扫描器）", access_analyzer: "IAM Access Analyzer", iam_controls: "IAM.x 控制项", guardduty: "GuardDuty"};
const ST = {open: ["pending", "未关闭"], closed: ["success", "已关闭"], failed: ["error", "失败"]};
const EX = [["SUCCEEDED", "成功", "success"], ["RUNNING", "运行中", "in-progress"], ["FAILED", "失败", "error"], ["TIMED_OUT", "超时", "error"], ["ABORTED", "中止", "stopped"]];

/* chart container with a chart / table switch (every chart has a table view) */
function ChartBox({title, description, chart, table}) {
  const [v, setV] = useState("chart");
  return <Container fitHeight header={<Header variant="h2" description={description}
      actions={<SegmentedControl selectedId={v} onChange={({detail}) => setV(detail.selectedId)} options={[{id: "chart", text: "图表"}, {id: "table", text: "表格"}]} />}>{title}</Header>}>
    {v === "chart" ? chart : table}</Container>;
}
const MiniTable = ({cols, rows}) => <Table variant="embedded" columnDefinitions={cols} items={rows} empty={<Muted>无数据</Muted>} />;

/* this month's cost of the services SecLoop uses (Cost Explorer; cached 1 h on the server, administrators can refresh) */
function CostCard({canRefresh}) {
  const [c, setC] = useState(null), [busy, setBusy] = useState(false);
  const get = async (force) => {
    setBusy(true);
    try { setC(await api(force ? "/api/cost/refresh" : "/api/cost", force ? {} : undefined)); } catch (e) { setC({error: e.message}); }
    setBusy(false);
  };
  useEffect(() => { get(false); }, []);
  const usd = (v) => "$" + Number(v || 0).toFixed(2);
  return <Container header={<Header variant="h2"
      description={c?.cachedAt ? `${c.period} · 数据读取于 ${fmt(c.cachedAt)} UTC（缓存 1 小时；Cost Explorer 数据每天更新数次，可能滞后 24 小时）` : "Cost Explorer"}
      actions={canRefresh && <Button iconName="refresh" loading={busy} onClick={() => get(true)}>刷新费用</Button>}>当月费用（美元）</Header>}>
    {!c ? <Spinner /> : c.error ? <Muted>{c.error}</Muted> : <SpaceBetween size="s">
      <ColumnLayout columns={3} variant="text-grid">
        {[["截至今天", c.monthToDate], ["本月剩余预测", c.forecast], ["全月约", c.estimatedMonth]].map(([k, n]) =>
          <div key={k}><Box variant="awsui-key-label">{k}</Box><Box variant="awsui-value-large">{usd(n)}</Box></div>)}
      </ColumnLayout>
      <Box>{(c.byService || []).slice(0, 8).map(x => `${x.service} ${usd(x.amount)}`).join(" · ") || "本月尚无费用数据"}</Box>
      {(c.notes || []).map((n, i) => <Muted key={i}>{n}</Muted>)}
    </SpaceBetween>}</Container>;
}

export default function Dashboard({cfg, stack}) {
  const [data, setData] = useState(null), [err, setErr] = useState(""), [days, setDays] = useState({value: "14", label: "最近 14 天"});
  const [fs, setFs] = useState({value: "", label: "全部状态"}), [fl, setFl] = useState({value: "", label: "全部标签"}), [page, setPage] = useState(1);
  const [fa, setFa] = useState({value: "", label: "全部账号"});
  const load = async (refresh) => { setErr(""); try { setData(await api("/api/dashboard" + (refresh ? "?refresh=1" : ""))); } catch (e) { setErr(e.message); } };
  useEffect(() => { load(false); }, []);
  const color = (l) => cfg.risk.levels[l]?.color, name = (l) => cfg.risk.levels[l]?.label || l;

  const v = useMemo(() => {
    if (!data) return null;
    const n = Number(days.value), now = Date.now(), since = now - n * 864e5, inRange = (t) => t && new Date(t).getTime() >= since;
    const inc = data.incidents.filter(x => !fa.value || x.account === fa.value), open = inc.filter(x => x.status !== "closed" && x.status !== "failed");
    const dayKeys = Array.from({length: n}, (_, i) => new Date(now - (n - 1 - i) * 864e5).toISOString().slice(0, 10));
    const daily = dayKeys.map(d => ({day: d, ...Object.fromEntries(LV.map(l => [l, inc.filter(x => x.label === l && String(x.first_seen || "").startsWith(d)).length]))}));
    const br = {};
    open.forEach(x => { const k = x.rule || "-"; br[k] = br[k] || {rule: k, label: x.label, count: 0}; br[k].count++; if (LV.indexOf(x.label) < LV.indexOf(br[k].label)) br[k].label = x.label; });
    const byRule = Object.values(br).sort((a, b) => b.count - a.count).slice(0, 12).map(r => ({...r, name: ruleName(r.rule)}));
    const sources = Object.keys(SRC).map(s => { const f = data.findings.filter(x => x.source === s && (!fa.value || x.account === fa.value)); return {source: s, name: SRC[s], total: f.length, ...Object.fromEntries(LV.map(l => [l, f.filter(x => x.label === l).length]))}; });
    const ex = data.executions.filter(x => inRange(x.start));
    return {inc, open, daily, byRule, sources, ex, inRange,
      pending: inc.filter(x => x.approval_status === "pending" && x.status !== "closed"),
      failed: inc.filter(x => x.status === "failed" && inRange(x.closed_at || x.last_seen)).length,
      closed: inc.filter(x => x.status === "closed" && inRange(x.closed_at)).length,
      untriaged: data.findings.filter(x => !x.triaged && (!fa.value || x.account === fa.value)).length,
      accounts: [...new Set([...data.incidents.map(x => x.account), ...data.findings.map(x => x.account)].filter(Boolean))].sort()};
  }, [data, days, fa]);

  const header = <Header variant="h1" description={data ? `账号 ${data.account} · ${data.region} · 栈 ${data.stack} · 更新于 ${fmt(data.generated)} UTC` : "按标签查看事件、发现与闭环执行情况"}
    actions={<SpaceBetween direction="horizontal" size="xs">
      {v?.accounts?.length > 1 && <Select selectedOption={fa} onChange={({detail}) => { setFa(detail.selectedOption); setPage(1); }}
        options={[{value: "", label: "全部账号"}, ...(v?.accounts || []).map(a => ({value: a, label: a}))]} />}
      <Select selectedOption={days} onChange={({detail}) => setDays(detail.selectedOption)} options={[["7", "最近 7 天"], ["14", "最近 14 天"], ["30", "最近 30 天"]].map(([value, label]) => ({value, label}))} />
      <Button iconName="refresh" onClick={() => load(true)}>刷新</Button></SpaceBetween>}>看板</Header>;
  if (!v) return <ContentLayout header={header}>{err ? <Alert type="error">加载失败：{err}</Alert> : <Box textAlign="center"><Spinner size="large" /></Box>}</ContentLayout>;

  const tiles = [...LV.map(l => [<LabelBadge key={l} cfg={cfg} level={l} />, v.open.filter(x => x.label === l).length, `未关闭 · 范围内新增 ${v.inc.filter(x => x.label === l && v.inRange(x.first_seen)).length}`]),
    ["待审批", v.pending.length, "需审批的处置"], ["闭环异常", v.failed, "处置失败 / 复测未通过"], ["已关闭", v.closed, "所选范围内"]];
  const incRows = v.inc.filter(x => (!fs.value || x.status === fs.value) && (!fl.value || x.label === fl.value)).sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen)));
  const series = (rows, xKey) => LV.map(l => ({title: name(l), type: "bar", color: color(l), data: rows.map(r => ({x: r[xKey], y: r[l] || 0}))}));

  return <ContentLayout header={header}>
    <SpaceBetween size="l">
      {err && <Alert type="error">刷新失败：{err}</Alert>}
      {(data.errors || []).map((e, i) => <Alert key={i} type="warning">{e}</Alert>)}
      <Container><ColumnLayout columns={6} variant="text-grid">
        {tiles.map(([k, n, s], i) => <div key={i}><Box variant="awsui-key-label">{k}</Box><Box variant="awsui-value-large">{n}</Box><Muted>{s}</Muted></div>)}
      </ColumnLayout></Container>
      {stack && !stack.scopedAccounts && <CostCard canRefresh={!!stack.canUpdate} />}
      <Grid gridDefinition={[{colspan: {default: 12, l: 7}}, {colspan: {default: 12, l: 5}}]}>
        <ChartBox title="每日新增事件" description="按标签"
          chart={<BarChart height={240} stackedBars hideFilter xScaleType="categorical" series={series(v.daily.map(d => ({...d, x: d.day.slice(5)})), "x")}
                           xTitle="日期" yTitle="事件数" ariaLabel="每日新增事件，按标签堆叠" empty={<Muted>无数据</Muted>} />}
          table={<MiniTable rows={v.daily} cols={[{id: "d", header: "日期", cell: r => r.day}, ...LV.map(l => ({id: l, header: name(l), cell: r => r[l]}))]} />} />
        <ChartBox title="未关闭事件 · 按规则" description="前 12 条规则；颜色为规则的标签"
          chart={<BarChart height={Math.max(160, v.byRule.length * 30)} horizontalBars stackedBars hideFilter xScaleType="categorical" xDomain={v.byRule.map(r => r.name)}
                           series={LV.filter(l => v.byRule.some(r => r.label === l)).map(l => ({title: name(l), type: "bar", color: color(l),
                             data: v.byRule.map(r => ({x: r.name, y: r.label === l ? r.count : 0}))}))}   // every series covers every rule, so bars stack on one row
                           yTitle="未关闭事件" ariaLabel="未关闭事件按规则" empty={<Muted>没有未关闭事件</Muted>} />}
          table={<MiniTable rows={v.byRule} cols={[{id: "r", header: "规则", cell: r => r.name}, {id: "l", header: "标签", cell: r => <LabelBadge cfg={cfg} level={r.label} />}, {id: "c", header: "未关闭", cell: r => r.count}]} />} />
      </Grid>
      <Grid gridDefinition={[{colspan: {default: 12, l: 7}}, {colspan: {default: 12, l: 5}}]}>
        <ChartBox title="Security Hub 活跃发现 · 按来源" description={v.untriaged ? `${v.untriaged} 条尚未进入闭环，按原始严重度计入` : "记录状态 ACTIVE，工作流 NEW / NOTIFIED"}
          chart={<BarChart height={200} horizontalBars stackedBars hideFilter xScaleType="categorical" series={series(v.sources, "name")} ariaLabel="Security Hub 活跃发现按来源" />}
          table={<MiniTable rows={v.sources} cols={[{id: "s", header: "来源", cell: r => r.name}, ...LV.map(l => ({id: l, header: name(l), cell: r => r[l]})), {id: "t", header: "合计", cell: r => r.total}]} />} />
        <Container fitHeight header={<Header variant="h2" description="所选时间范围">闭环流水线执行</Header>}>
          <SpaceBetween size="m">
            <ColumnLayout columns={5} variant="text-grid">{EX.map(([k, n, t]) => <div key={k}><Box variant="awsui-key-label">{n}</Box>
              <StatusIndicator type={t}>{v.ex.filter(x => x.status === k).length}</StatusIndicator></div>)}</ColumnLayout>
            {v.ex.filter(x => !["SUCCEEDED", "RUNNING"].includes(x.status)).slice(0, 5).map(x => <Muted key={x.name}>{x.status} · {fmt(x.start)} · {x.name.slice(0, 36)}</Muted>)}
          </SpaceBetween>
        </Container>
      </Grid>
      <Table variant="container" items={v.pending} empty={<Muted>没有待审批的处置</Muted>}
        header={<Header variant="h2" counter={`(${v.pending.length})`} description="在已登录 AWS 凭证的终端执行审批命令">待审批</Header>}
        columnDefinitions={[{id: "l", header: "标签", width: 80, cell: x => <LabelBadge cfg={cfg} level={x.label} />}, {id: "t", header: "事件", cell: x => x.title},
          {id: "r", header: "规则", cell: x => ruleName(x.rule)}, {id: "f", header: "发现时间", cell: x => fmt(x.first_seen)},
          {id: "c", header: "审批命令", cell: x => <Box variant="code">scripts/approve.sh {x.key} approve|reject</Box>}]} />
      <Table variant="container" wrapLines items={incRows.slice((page - 1) * 20, page * 20)} empty={<Muted>没有符合条件的事件</Muted>}
        header={<Header variant="h2" counter={`(${incRows.length})`}>事件</Header>}
        filter={<SpaceBetween direction="horizontal" size="xs">
          <Select selectedOption={fs} onChange={({detail}) => { setFs(detail.selectedOption); setPage(1); }} options={[["", "全部状态"], ["open", "未关闭"], ["closed", "已关闭"], ["failed", "失败"]].map(([value, label]) => ({value, label}))} />
          <Select selectedOption={fl} onChange={({detail}) => { setFl(detail.selectedOption); setPage(1); }} options={[{value: "", label: "全部标签"}, ...LV.map(l => ({value: l, label: name(l)}))]} /></SpaceBetween>}
        pagination={<Pagination currentPageIndex={page} pagesCount={Math.max(1, Math.ceil(incRows.length / 20))} onChange={({detail}) => setPage(detail.currentPageIndex)} />}
        columnDefinitions={[
          {id: "l", header: "标签", width: 80, cell: x => <LabelBadge cfg={cfg} level={x.label} />},
          {id: "s", header: "状态", width: 120, cell: x => <SpaceBetween size="xxxs"><StatusIndicator type={(ST[x.status] || ["info"])[0]}>{(ST[x.status] || [, x.status])[1]}</StatusIndicator>
            {x.approval_status === "pending" && <StatusIndicator type="pending">待审批</StatusIndicator>}</SpaceBetween>},
          {id: "t", header: "事件", cell: x => x.title}, {id: "a", header: "账号", width: 130, cell: x => <Box variant="code">{x.account || "-"}</Box>},
          {id: "r", header: "规则", cell: x => ruleName(x.rule)},
          {id: "n", header: "次数", width: 70, cell: x => x.occurrences}, {id: "f", header: "首次", width: 150, cell: x => fmt(x.first_seen)},
          {id: "z", header: "最近", width: 150, cell: x => fmt(x.last_seen)}, {id: "c", header: "关闭", width: 150, cell: x => fmt(x.closed_at)},
          {id: "k", header: "事件 ID", width: 160, cell: x => <Box variant="code">{x.key}</Box>}]} />
    </SpaceBetween>
  </ContentLayout>;
}
