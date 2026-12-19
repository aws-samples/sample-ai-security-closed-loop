// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import FormField from "@cloudscape-design/components/form-field";
import Input from "@cloudscape-design/components/input";
import Select from "@cloudscape-design/components/select";
import Table from "@cloudscape-design/components/table";
import {LabelBadge, Muted, EmailsInput, WHEN, opt, pick} from "../common.jsx";
import {useRuleFilter} from "./Risk.jsx";

export default function Alerting({cfg, edit, updateBtn}) {
  const n = cfg.notify, f = useRuleFilter(20);
  const rule = (id) => n.rules[id] || {when: "immediate", to: []};
  const setRule = (id, k, v) => edit(c => { c.notify.rules[id] = {...rule(id), [k]: v}; });
  const dflt = n.defaultTo.join(", ") || "（未填写默认收件人）";
  return <ContentLayout header={<Header variant="h1" actions={updateBtn}
      description="按发现设置告警时机和告警人邮箱，邮件经 Amazon SES 发送。收件人留空时发给默认收件人。">告警</Header>}>
    <SpaceBetween size="l">
      <Container header={<Header variant="h2" description="SES 处于沙箱时只能发给已验证的地址">邮件</Header>}>
        <ColumnLayout columns={2}>
          <FormField label="SES 发件地址" description="该地址或其域名需在 SES 中验证">
            <Input value={n.ses.from} placeholder="security-alerts@your-domain.com" onChange={({detail}) => edit(c => { c.notify.ses.from = detail.value; })} /></FormField>
          <FormField label="默认收件人" description="多个地址用逗号分隔">
            <EmailsInput value={n.defaultTo} placeholder="oncall@your-domain.com" onChange={(v) => edit(c => { c.notify.defaultTo = v; })} /></FormField>
        </ColumnLayout>
      </Container>
      <Table variant="container" items={f.items} trackBy="id" filter={f.filter} pagination={f.pagination} wrapLines
        header={<Header variant="h2" counter={`(${f.total})`}>按发现</Header>}
        columnDefinitions={[
          {id: "name", header: "发现", cell: r => <SpaceBetween size="xxxs">{r.name}<Muted>{r.group}</Muted></SpaceBetween>},
          {id: "label", header: "标签", width: 80, cell: r => <LabelBadge cfg={cfg} level={cfg.risk.labels[r.id]} />},
          {id: "when", header: "告警时机", width: 160, cell: r => <Select selectedOption={pick(WHEN, rule(r.id).when)} options={opt(WHEN)} ariaLabel={"告警时机：" + r.name}
                                                                     onChange={({detail}) => setRule(r.id, "when", detail.selectedOption.value)} />},
          {id: "to", header: "告警人邮箱", width: 380, cell: r => rule(r.id).when === "none" ? <Muted>不告警</Muted> :
            <EmailsInput value={rule(r.id).to} placeholder={"默认：" + dflt} ariaLabel={"告警人邮箱：" + r.name} onChange={(v) => setRule(r.id, "to", v)} />},
        ]} />
      <Container header={<Header variant="h2">其他通知</Header>}>
        <ColumnLayout columns={2}>
          <SpaceBetween size="s">
            <FormField label="日报发送时间" description="汇总告警时机为“日报汇总”的事件（UTC，HH:MM）">
              <Input value={n.digest.time} onChange={({detail}) => edit(c => { c.notify.digest.time = detail.value; })} /></FormField>
            <FormField label="日报收件人"><EmailsInput value={n.digest.to} placeholder={"默认：" + dflt} onChange={(v) => edit(c => { c.notify.digest.to = v; })} /></FormField>
          </SpaceBetween>
          <FormField label="闭环异常收件人" description="采集 / 处置失败、复测未通过">
            <EmailsInput value={n.loopFailure.to} placeholder={"默认：" + dflt} onChange={(v) => edit(c => { c.notify.loopFailure.to = v; })} /></FormField>
        </ColumnLayout>
      </Container>
    </SpaceBetween>
  </ContentLayout>;
}
