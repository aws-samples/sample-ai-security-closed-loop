// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React from "react";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Container from "@cloudscape-design/components/container";
import SpaceBetween from "@cloudscape-design/components/space-between";
import FormField from "@cloudscape-design/components/form-field";
import Input from "@cloudscape-design/components/input";
import Select from "@cloudscape-design/components/select";
import Checkbox from "@cloudscape-design/components/checkbox";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import {opt, pick} from "../common.jsx";

export default function Analysis({cfg, edit, updateBtn}) {
  const a = cfg.analysis.agent, set = (k) => ({detail}) => edit(c => { c.analysis.agent[k] = detail.value; });
  const num = (k) => ({detail}) => edit(c => { c.analysis.agent[k] = Number(detail.value); });
  return <ContentLayout header={<Header variant="h1" actions={updateBtn}
      description="标签为“高”的 CloudTrail 规则与泄漏报告事件交给 DevOps Agent 取证并写调查报告。DevOps Agent 只读，只出报告，不改标签、不执行处置。">研判与 DevOps Agent</Header>}>
    <SpaceBetween size="l">
      <Container header={<Header variant="h2">DevOps Agent</Header>}>
        <SpaceBetween size="l">
          <ColumnLayout columns={2}>
            <FormField label="安全调查 Agent Space ID" description="为安全调查单独创建的 Agent Space">
              <Input value={a.agentSpaceId} placeholder="例如 26b798cd-…" onChange={set("agentSpaceId")} /></FormField>
            <FormField label="调查任务优先级">
              <Select selectedOption={pick([["CRITICAL", "CRITICAL"], ["HIGH", "HIGH"]], a.taskPriority)} options={opt([["CRITICAL", "CRITICAL"], ["HIGH", "HIGH"]])}
                      onChange={({detail}) => edit(c => { c.analysis.agent.taskPriority = detail.selectedOption.value; })} /></FormField>
          </ColumnLayout>
          <ColumnLayout columns={4}>
            <FormField label="取回报告间隔（分钟）"><Input type="number" value={String(a.pollMinutes)} onChange={num("pollMinutes")} /></FormField>
            <FormField label="调查超时（分钟）"><Input type="number" value={String(a.timeoutMinutes)} onChange={num("timeoutMinutes")} /></FormField>
            <FormField label="月度调查小时告警阈值"><Input type="number" value={String(a.monthlyHoursAlert)} onChange={num("monthlyHoursAlert")} /></FormField>
            <FormField label="凭证泄漏默认回溯（分钟）" description="7 天 = 10080">
              <Input type="number" value={String(cfg.analysis.leak.lookbackMinutes)} onChange={({detail}) => edit(c => { c.analysis.leak.lookbackMinutes = Number(detail.value); })} /></FormField>
          </ColumnLayout>
          <SpaceBetween size="xs">
            <Checkbox checked={!!a.guardrailOn} onChange={({detail}) => edit(c => { c.analysis.agent.guardrailOn = detail.checked; })}>托管内容安全 Guardrail 保持开启</Checkbox>
            <Checkbox checked={!!a.readOnlyRole} onChange={({detail}) => edit(c => { c.analysis.agent.readOnlyRole = detail.checked; })}>Agent Space 使用只读 IAM 角色</Checkbox>
          </SpaceBetween>
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  </ContentLayout>;
}
