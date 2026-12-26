// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React, {useState} from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import FormField from "@cloudscape-design/components/form-field";
import Input from "@cloudscape-design/components/input";
import Select from "@cloudscape-design/components/select";
import Table from "@cloudscape-design/components/table";
import TextFilter from "@cloudscape-design/components/text-filter";
import Pagination from "@cloudscape-design/components/pagination";
import Button from "@cloudscape-design/components/button";
import Box from "@cloudscape-design/components/box";
import {M, LV, LabelBadge, Muted} from "../common.jsx";

export const GROUPS = [...new Set(M.LABEL_RULES.map(r => r.group))];
/* group filter + text filter + pagination shared by the label and alerting tables */
export function useRuleFilter(pageSize = 100) {   // all rules on one page (filter by source to narrow down)
  const [group, setGroup] = useState(null), [q, setQ] = useState(""), [page, setPage] = useState(1);
  const all = M.LABEL_RULES.filter(r => (!group || r.group === group.value) && (!q || (r.name + r.id).toLowerCase().includes(q.toLowerCase())));
  const items = all.slice((page - 1) * pageSize, page * pageSize);
  const filter = <SpaceBetween direction="horizontal" size="xs">
    <TextFilter filteringText={q} filteringPlaceholder="搜索规则" countText={`${all.length} 条`} onChange={({detail}) => { setQ(detail.filteringText); setPage(1); }} />
    <Select selectedOption={group || {value: "", label: "全部来源"}} options={[{value: "", label: "全部来源"}, ...GROUPS.map(g => ({value: g, label: g}))]}
            onChange={({detail}) => { setGroup(detail.selectedOption.value ? detail.selectedOption : null); setPage(1); }} />
  </SpaceBetween>;
  const pagination = <Pagination currentPageIndex={page} pagesCount={Math.max(1, Math.ceil(all.length / pageSize))} onChange={({detail}) => setPage(detail.currentPageIndex)} />;
  return {items, filter, pagination, total: all.length};
}

export default function Risk({cfg, edit, updateBtn}) {
  const L = cfg.risk.levels, f = useRuleFilter();
  const lvOpts = LV.map(l => ({value: l, label: L[l].label}));
  const count = (l) => M.LABEL_RULES.filter(r => cfg.risk.labels[r.id] === l).length;
  return <ContentLayout header={<Header variant="h1" actions={updateBtn}
      description="每类发现对应一个固定标签。标签决定是否交 DevOps Agent 调查，并作为告警的默认时机；处置方式由“处置方式”页决定。">风险等级</Header>}>
    <SpaceBetween size="l">
      <ColumnLayout columns={3}>
        {LV.map(l => <Container key={l} header={<Header variant="h3" counter={`(${count(l)} 条规则)`}><LabelBadge cfg={cfg} level={l} /></Header>}>
          <SpaceBetween size="s">
            <ColumnLayout columns={2}>
              <FormField label="名称"><Input value={L[l].label} onChange={({detail}) => edit(c => { c.risk.levels[l].label = detail.value; })} /></FormField>
              <FormField label="颜色"><input type="color" value={L[l].color} aria-label="颜色" style={{width: 56, height: 32, border: 0, background: "none", padding: 0}}
                                             onChange={(e) => { const v = e.target.value; edit(c => { c.risk.levels[l].color = v; }); }} /></FormField>
            </ColumnLayout>
            <FormField label="说明"><Input value={L[l].desc} onChange={({detail}) => edit(c => { c.risk.levels[l].desc = detail.value; })} /></FormField>
          </SpaceBetween>
        </Container>)}
      </ColumnLayout>
      <Table variant="container" items={f.items} trackBy="id" filter={f.filter} pagination={f.pagination} wrapLines
        header={<Header variant="h2" counter={`(${M.LABEL_RULES.length})`}
          actions={<Button onClick={() => confirm("把所有规则恢复为默认标签？") && edit(c => { M.LABEL_RULES.forEach(r => { c.risk.labels[r.id] = r.def; }); })}>恢复默认标签</Button>}>标签规则</Header>}
        columnDefinitions={[
          {id: "group", header: "来源", width: 170, cell: r => <Muted>{r.group}</Muted>},
          {id: "name", header: "规则", cell: r => <SpaceBetween size="xxxs">{r.name}{cfg.risk.labels[r.id] !== r.def && <Muted>默认：{L[r.def].label}</Muted>}</SpaceBetween>},
          {id: "id", header: "规则 ID", width: 200, cell: r => <Box variant="code">{r.id}</Box>},
          {id: "label", header: "标签", width: 190, cell: r => <SpaceBetween direction="horizontal" size="xs" alignItems="center">
            <LabelBadge cfg={cfg} level={cfg.risk.labels[r.id]} />
            <Select selectedOption={lvOpts.find(o => o.value === cfg.risk.labels[r.id])} options={lvOpts} ariaLabel={"标签：" + r.name}
                    onChange={({detail}) => edit(c => { c.risk.labels[r.id] = detail.selectedOption.value; })} /></SpaceBetween>},
        ]} />
    </SpaceBetween>
  </ContentLayout>;
}
