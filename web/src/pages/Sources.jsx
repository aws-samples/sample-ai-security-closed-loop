// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Toggle from "@cloudscape-design/components/toggle";
import Select from "@cloudscape-design/components/select";
import Input from "@cloudscape-design/components/input";
import Textarea from "@cloudscape-design/components/textarea";
import Checkbox from "@cloudscape-design/components/checkbox";
import FormField from "@cloudscape-design/components/form-field";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import Badge from "@cloudscape-design/components/badge";
import Alert from "@cloudscape-design/components/alert";
import {M, LabelBadge, Muted, opt, pick} from "../common.jsx";

function Param({cfg, edit, sid, p}) {
  const [k, label, type, , pairs] = p, v = cfg.ingestion.params[sid]?.[k];
  const set = (x) => edit(c => { c.ingestion.params[sid][k] = x; });
  if (type === "select") return <FormField label={label}><Select selectedOption={pick(pairs, v)} options={opt(pairs)} onChange={({detail}) => set(detail.selectedOption.value)} /></FormField>;
  if (type === "number") return <FormField label={label}><Input type="number" value={String(v ?? "")} onChange={({detail}) => set(Number(detail.value))} /></FormField>;
  if (type === "bool") return <Checkbox checked={!!v} onChange={({detail}) => set(detail.checked)}>{label}</Checkbox>;
  return <FormField label={label}><Input value={v ?? ""} onChange={({detail}) => set(detail.value)} /></FormField>;
}

export default function Sources({cfg, edit, updateBtn}) {
  const on = cfg.ingestion.sources, list = M.SOURCES.filter(s => s.L === 1 && !s.threat), threat = M.SOURCES.filter(s => s.L === 1 && s.threat);
  const ct = M.CT_RULES.filter(r => M.DEPLOYED_CT_RULES.includes(r.id));
  const ctp = cfg.ingestion.params.ct_detect;
  return <ContentLayout header={<Header variant="h1" actions={updateBtn} description="身份与访问管理、威胁检测的信号来源，所有发现汇聚到 Security Hub。">信号来源</Header>}>
    <SpaceBetween size="l">
      <Table variant="container" header={<Header variant="h2" counter={`(${list.filter(s => on[s.id]).length}/${list.length})`}>身份与访问管理</Header>}
        items={list} trackBy="id" wrapLines columnDefinitions={[
          {id: "on", header: "启用", width: 90, cell: s => <Toggle checked={!!on[s.id]} ariaLabel={s.name} onChange={({detail}) => edit(c => { c.ingestion.sources[s.id] = detail.checked; })} />},
          {id: "name", header: "来源", cell: s => <SpaceBetween size="xxxs"><b>{s.name}</b><Muted>{s.desc}</Muted></SpaceBetween>},
          {id: "params", header: "设置", width: 260, cell: s => on[s.id] && s.params ? <SpaceBetween size="xs">{s.params.filter(p => p[2] !== "note").map(p => <Param key={p[0]} cfg={cfg} edit={edit} sid={s.id} p={p} />)}</SpaceBetween> : <Muted>—</Muted>},
        ]} />
      {on.cspm_iam && !on.config && <Alert type="error">IAM.x 控制项依赖 Config 记录。</Alert>}
      <Table variant="container" header={<Header variant="h2" description="标签按 GuardDuty 严重度映射（“风险等级”页）；与 CloudTrail 规则重复的身份类发现会合并到同一事件">威胁检测</Header>}
        items={threat} trackBy="id" wrapLines columnDefinitions={[
          {id: "on", header: "启用", width: 90, cell: s => <Toggle checked={!!on[s.id]} ariaLabel={s.name} onChange={({detail}) => edit(c => { c.ingestion.sources[s.id] = detail.checked; })} />},
          {id: "name", header: "来源", cell: s => <SpaceBetween size="xxxs"><b>{s.name}</b><Muted>{s.desc}</Muted></SpaceBetween>},
          {id: "params", header: "设置", width: 260, cell: s => on[s.id] && s.params ? <SpaceBetween size="xs">{s.params.map(p => <Param key={p[0]} cfg={cfg} edit={edit} sid={s.id} p={p} />)}</SpaceBetween> : <Muted>—</Muted>},
        ]} />
      <Container header={<Header variant="h2" description="IAM 高权限扫描、Identity Center 高权限分配扫描和“授予高权限策略”规则共用">高权限策略清单</Header>}>
        <ColumnLayout columns={2}>
          <FormField label="托管策略 ARN" description="每行或用逗号分隔一个">
            <Textarea rows={3} value={String(cfg.identityRisk.policies).split(",").map(x => x.trim()).filter(Boolean).join("\n")}
              onChange={({detail}) => edit(c => { c.identityRisk.policies = detail.value.split(/[\n,]+/).map(x => x.trim()).filter(Boolean).join(","); })} />
          </FormField>
          <Checkbox checked={!!cfg.identityRisk.inlineWildcard} onChange={({detail}) => edit(c => { c.identityRisk.inlineWildcard = detail.checked; })}>
            内联策略含 Action "*" + Resource "*" 也视为高权限</Checkbox>
        </ColumnLayout>
      </Container>
      <Table variant="container" wrapLines trackBy="id" items={ct}
        header={<Header variant="h2" counter={`(${ct.filter(r => cfg.ingestion.ctRules[r.id]?.on).length}/${ct.length})`}
          actions={<Toggle checked={!!on.ct_detect} onChange={({detail}) => edit(c => { c.ingestion.sources.ct_detect = detail.checked; })}>启用 CloudTrail 活动检测</Toggle>}>CloudTrail 活动检测</Header>}
        columnDefinitions={[
          {id: "on", header: "启用", width: 90, cell: r => <Toggle disabled={!on.ct_detect} checked={!!cfg.ingestion.ctRules[r.id]?.on} ariaLabel={r.name}
                                                                  onChange={({detail}) => edit(c => { c.ingestion.ctRules[r.id].on = detail.checked; })} />},
          {id: "name", header: "规则", cell: r => <b>{r.name}</b>},
          {id: "mode", header: "类型", width: 90, cell: r => <Badge color={r.mode === "realtime" ? "blue" : "grey"}>{r.mode === "realtime" ? "实时" : "聚合"}</Badge>},
          {id: "match", header: "匹配条件", cell: r => <Muted>{r.match}</Muted>},
          {id: "label", header: "标签", width: 90, cell: r => <LabelBadge cfg={cfg} level={cfg.risk.labels["ct:" + r.id] || "MEDIUM"} />},
        ]}
        footer={on.ct_detect && <ColumnLayout columns={3}>
          <FormField label="批量创建用户：阈值（次数）"><Input type="number" value={String(ctp.bulkUserThreshold)} onChange={({detail}) => edit(c => { c.ingestion.params.ct_detect.bulkUserThreshold = Number(detail.value); })} /></FormField>
          <FormField label="批量创建用户：时间窗口（分钟）"><Input type="number" value={String(ctp.bulkUserWindowMin)} onChange={({detail}) => edit(c => { c.ingestion.params.ct_detect.bulkUserWindowMin = Number(detail.value); })} /></FormField>
        </ColumnLayout>} />
    </SpaceBetween>
  </ContentLayout>;
}
