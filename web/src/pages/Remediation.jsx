// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Toggle from "@cloudscape-design/components/toggle";
import Select from "@cloudscape-design/components/select";
import Popover from "@cloudscape-design/components/popover";
import Button from "@cloudscape-design/components/button";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Link from "@cloudscape-design/components/link";
import FormField from "@cloudscape-design/components/form-field";
import Box from "@cloudscape-design/components/box";
import Badge from "@cloudscape-design/components/badge";
import {M, LabelBadge, Muted, RULE_NAME, WHEN} from "../common.jsx";

const EXEC = [["auto", "自动执行"], ["approve", "需审批"], ["notify", "仅通知"]];
const execOf = (pb) => pb.action.startsWith("AUTO_") ? pb.approval : "notify";
const RB = Object.fromEntries(M.RUNBOOK_CATALOG.map(r => [r.id, r]));

function RunbookCard({pb, onPick}) {
  const r = RB[pb.runbook];
  const opts = [{value: "", label: "（无，只通知）"}, ...M.RUNBOOK_CATALOG.map(x => ({value: x.id, label: x.id, description: x.deployed ? x.owner : "未部署"}))];
  return <SpaceBetween size="m">
    {r ? <>
      <SpaceBetween direction="horizontal" size="xs"><StatusIndicator type={r.deployed ? "success" : "stopped"}>{r.deployed ? "已部署" : "未部署：匹配的发现只通知"}</StatusIndicator><Muted>{r.owner}</Muted></SpaceBetween>
      <Box>{r.desc}</Box>
      <KeyValuePairs columns={1} items={[
        {label: "参数", value: r.params}, {label: "回滚", value: r.rollback || "（无）"}, {label: "复测", value: r.verify},
        {label: "脚本", value: r.link ? <SpaceBetween size="xxxs"><Link external href={r.link}>在 Systems Manager 控制台查看文档内容</Link>{r.src && <Muted>源码：{r.src}</Muted>}</SpaceBetween> : "未部署，暂无脚本"}]} />
    </> : <Muted>未选择 Runbook：匹配的发现只通知。</Muted>}
    <FormField label="更换 Runbook">
      <Select selectedOption={opts.find(o => o.value === (pb.runbook || ""))} options={opts} expandToViewport onChange={({detail}) => onPick(detail.selectedOption.value)} /></FormField>
  </SpaceBetween>;
}

export default function Remediation({cfg, edit, updateBtn}) {
  const rows = cfg.routing.playbooks.map((pb, i) => ({pb, i, ids: M.playbookLabels(pb), title: M.playbookTitle(pb)})).filter(x => x.ids.length);
  const setExec = (i, v) => edit(c => {
    const pb = c.routing.playbooks[i];
    if (v === "notify") { if (pb.action.startsWith("AUTO_")) pb.autoAction = pb.action; pb.action = "NOTIFY"; }
    else { if (!pb.action.startsWith("AUTO_")) pb.action = pb.autoAction || "AUTO_SSM"; pb.approval = v; }
  });
  const setRunbook = (i, id) => edit(c => { const pb = c.routing.playbooks[i], r = RB[id]; pb.runbook = id; pb.rollback = r ? r.rollback : ""; if (r) pb.verify = r.verify; });
  const whenName = Object.fromEntries(WHEN);
  return <ContentLayout header={<Header variant="h1" actions={updateBtn}
      description="每类发现的处置。通知方式来自“告警”页（此处只读）；执行方式和 Runbook 可以修改。Runbook 已部署且处置所需信息齐全时才执行，否则只通知。需审批的处置在收到待审批邮件后执行 scripts/approve.sh 批准。">处置方式</Header>}>
    <Table variant="full-page" stickyHeader wrapLines trackBy="i" items={rows}
      header={<Header variant="h2" counter={`(${rows.filter(x => x.pb.on).length}/${rows.length})`}>处置剧本</Header>}
      columnDefinitions={[
        {id: "on", header: "启用", width: 80, cell: ({pb, i}) => <Toggle checked={!!pb.on} ariaLabel={pb.id} onChange={({detail}) => edit(c => { c.routing.playbooks[i].on = detail.checked; })} />},
        {id: "find", header: "发现", cell: ({ids, title}) => title   // GuardDuty: chosen by the affected resource; the label comes from the severity
          ? <SpaceBetween size="xxxs"><span>{title}</span><Muted>标签按 GuardDuty 严重度（严重 / 高 / 中 / 低），见“风险等级”页</Muted></SpaceBetween>
          : <SpaceBetween size="xxxs">{ids.map(id => <span key={id}>{RULE_NAME[id]}</span>)}</SpaceBetween>},
        {id: "notify", header: "通知方式", width: 200, cell: ({ids}) => <SpaceBetween size="xxxs">{ids.map(id => <SpaceBetween key={id} direction="horizontal" size="xs">
          <LabelBadge cfg={cfg} level={cfg.risk.labels[id]} /><Muted>{whenName[(cfg.notify.rules[id] || {}).when] || "立即告警"}</Muted></SpaceBetween>)}</SpaceBetween>},
        {id: "exec", header: "执行方式", width: 170, cell: ({pb, i}) => <Select selectedOption={{value: execOf(pb), label: Object.fromEntries(EXEC)[execOf(pb)]}}
            options={EXEC.map(([value, label]) => ({value, label}))} ariaLabel={"执行方式：" + pb.id} onChange={({detail}) => setExec(i, detail.selectedOption.value)} />},
        {id: "rb", header: "Runbook", width: 360, cell: ({pb, i}) => <Popover triggerType="custom" size="large" position="left" renderWithPortal dismissButton
            header={pb.runbook || "未选择 Runbook"} content={<RunbookCard pb={pb} onPick={(id) => setRunbook(i, id)} />}>
          <SpaceBetween direction="horizontal" size="xs" alignItems="center">
            <Button variant="inline-link" iconName="caret-down-filled" iconAlign="right" wrapText={false}>{pb.runbook || "（无）"}</Button>
            {pb.runbook && RB[pb.runbook] && !RB[pb.runbook].deployed && <Badge color="grey">未部署</Badge>}</SpaceBetween></Popover>},
      ]} />
  </ContentLayout>;
}
