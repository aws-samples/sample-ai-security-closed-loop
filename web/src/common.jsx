// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import React, {useEffect, useState} from "react";
import Box from "@cloudscape-design/components/box";
import Input from "@cloudscape-design/components/input";
import Auth from "./auth.js";

export const M = window.SecLoopModel;   // shared configuration model (console/model.js)
export const LV = M.LEVELS;
export const WHEN = [["immediate", "立即告警"], ["digest", "日报汇总"], ["none", "不告警"]];
export const opt = (pairs) => pairs.map(([value, label]) => ({value, label}));
export const pick = (pairs, v) => opt(pairs).find(o => o.value === v) || null;
export const RULE_NAME = Object.fromEntries(M.LABEL_RULES.map(r => [r.id, r.name]));
export const ruleName = (id) => RULE_NAME[id] || RULE_NAME["ct:" + id] || {iam_high_priv: "IAM 高权限扫描", idc_high_priv: "Identity Center 高权限分配",
  aa_external: "Access Analyzer 外部访问", aa_unused: "Access Analyzer 未使用访问", leak_reported: "人工报告疑似凭证泄漏",
  exposure_public: "公网暴露扫描"}[id] || id || "-";

/* label shown as a coloured dot + its name: colour never carries the meaning alone */
export function LabelBadge({cfg, level}) {
  const l = cfg.risk.levels[level] || {label: level, color: "#8a93a6"};
  return <span style={{display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap", fontWeight: 600}}>
    <span style={{width: 10, height: 10, borderRadius: "50%", background: l.color, flex: "none"}} />{l.label}</span>;
}

/* comma separated e-mail list; committed on blur so typing is not disturbed */
export const splitEmails = (v) => String(v || "").split(/[,，;；\s]+/).map(x => x.trim()).filter(Boolean);
export function EmailsInput({value, onChange, placeholder, ariaLabel}) {
  const [text, setText] = useState((value || []).join(", "));
  useEffect(() => setText((value || []).join(", ")), [JSON.stringify(value)]);
  return <Input value={text} placeholder={placeholder} ariaLabel={ariaLabel} onChange={({detail}) => setText(detail.value)}
                onBlur={() => onChange(splitEmails(text))} />;
}

export const fmt = (t) => t ? String(t).replace("T", " ").slice(0, 16) : "-";
export const Muted = ({children}) => <Box color="text-body-secondary" fontSize="body-s">{children}</Box>;

export async function api(path, body) {
  const opt = body ? {method: "POST", headers: {"Content-Type": "application/json", "X-SecLoop-Console": "1"}, body: JSON.stringify(body)} : {};
  const r = await Auth.fetch(path, opt);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || j.message || String(r.status));
  return j;
}
export {Auth};
