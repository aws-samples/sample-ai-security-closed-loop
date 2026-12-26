# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Appends part E (organization setup commands, their effect and the service-linked roles they lead to) to
docs/images/permission-model.svg. Idempotent: an existing part E is replaced. usage: python3 diagrams/tools/permission_model_part_e.py"""
import html
import os
import re

SVG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "images", "permission-model.svg")
F = "font-family=\"'Noto Sans SC','PingFang SC','Microsoft YaHei',sans-serif\""
GRAY, RED = "#5f6b7a", "#d91515"
ROWS = [
    ("org-bootstrap.sh（在管理账号运行）", None, None),
    ("cloudformation activate-organizations-access", "开启 StackSets 组织可信访问（服务托管 StackSet 的前提）",
     "管理账号：AWSServiceRoleForCloudFormationStackSetsOrgAdmin —— 只读组织结构；是成员账号 stacksets-exec-* 唯一信任的主体"),
    ("organizations enable-aws-service-access ×4（Security Hub、Access Analyzer、CloudTrail、GuardDuty）", "各服务的组织可信访问",
     "通常不立即创建；服务在账号中首次使用对应功能时创建（见下方“后续”行）"),
    ("organizations register-delegated-administrator（StackSets）", "安全账号成为 StackSets 委派管理员：可创建部署到成员账号的服务托管 StackSet（CallAs=DELEGATED_ADMIN）", "无"),
    ("securityhub enable-organization-admin-account", "安全账号成为 Security Hub 管理员（按区域）：可加入成员、设置自动开启；不开启成员账号",
     "安全账号尚未开启 Security Hub 时可能随之开启并创建 AWSServiceRoleForSecurityHub（主栈本来也会开启）"),
    ("guardduty enable-organization-admin-account", "安全账号成为 GuardDuty 管理员（按区域）：可加入成员、设置自动开启；不开启成员账号",
     "安全账号尚无 detector 时可能创建 AWSServiceRoleForAmazonGuardDuty"),
    ("organizations register-delegated-administrator（Access Analyzer）", "安全账号可创建组织级分析器", "无"),
    ("cloudtrail register-organization-delegated-admin", "安全账号可创建组织 trail（trail 属于管理账号）", "无"),
    ("organizations register-delegated-administrator（sso，可选）", "Identity Center 扫描可读取权限集与分配（需组织实例）", "无"),
    ("后续（开启组织管理之后）", None, None),
    ("首个服务托管 StackSet 实例部署到成员账号", "创建成员栈：secloop-org-member、事件转发、Config 记录器；监测与处置模式另有处置执行角色与 Runbook",
     "成员账号：…StackSetsOrgMember（只能创建 stacksets-exec-* 并附加 AdministratorAccess）；stacksets-exec-<hash> 为普通角色、AdministratorAccess、只信任管理账号的 OrgAdmin SLR，SCP 可约束"),
    ("成员账号开启 Security Hub（create-members / 自动开启）", "该账号产生发现，并由服务汇聚到安全账号",
     "成员账号：AWSServiceRoleForSecurityHub —— 运行控制项检查、管理自身的 Config 规则"),
    ("成员账号开启 GuardDuty（create-members / 自动开启）", "该账号产生威胁发现，并由服务汇聚到安全账号",
     "成员账号：AWSServiceRoleForAmazonGuardDuty —— 读取 EC2 / VPC / EKS / Lambda / S3 等数据进行分析（开启恶意软件防护时另有 SLR）"),
    ("成员栈创建 AWS Config 记录器", "记录 IAM 资源（IAM.x 控制项需要）", "成员账号：AWSServiceRoleForConfig —— 只读记录资源配置"),
    ("创建组织级 Access Analyzer", "分析全组织的外部访问 / 未使用访问", "安全账号：AWSServiceRoleForAccessAnalyzer —— 读取各账号资源策略"),
    ("创建组织 trail", "把全组织的管理事件写入安全账号的桶（审计）", "管理账号：AWSServiceRoleForCloudTrail —— 管理组织 trail、读取组织"),
]
COLS = [(20, 400, "命令 / 后续部署"), (420, 440, "作用"), (860, 520, "由此创建的服务关联角色（SLR）与用途")]


def width(s, size=11.5):
    return sum(size * (0.55 if ord(c) < 128 else 1.0) for c in s)


def wrap(s, w, size=11.5):
    """Wrap at spaces and between CJK characters; ASCII words (ARNs, role names, commands) are never split unless longer than a line."""
    tokens = re.findall(r"[\x21-\x7e]+|\s|.", s)
    lines, cur = [], ""
    for tok in tokens:
        if width(cur + tok, size) <= w - 16:
            cur += tok
            continue
        if cur.strip():
            lines.append(cur.rstrip())
        cur = "" if tok.isspace() else tok
        while width(cur, size) > w - 16:   # a single token longer than the cell
            cut = max(1, int((w - 16) / (size * 0.55)))
            lines.append(cur[:cut]); cur = cur[cut:]
    return lines + [cur.rstrip()] if cur.strip() else lines


def t(x, y, s, size=11.5, w="normal", c="#16191f"):
    return f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{w}" fill="{c}" text-anchor="start" {F}>{html.escape(s)}</text>'


def main():
    svg = open(SVG, encoding="utf-8").read()
    svg = re.sub(r'\n<g id="part-e">.*?</g>', "", svg, flags=re.S)   # replace an earlier part E
    base = int(re.search(r'data-base-height="(\d+)"', svg).group(1)) if 'data-base-height' in svg else int(re.search(r'<svg[^>]* height="(\d+)"', svg).group(1))
    y = base + 10
    out = ['<g id="part-e">', f'<line x1="20" y1="{y}" x2="1380" y2="{y}" stroke="#d1d5db" stroke-width="1"/>',
           t(20, y + 30, "E. 组织授权命令与由此产生的服务关联角色", 17, "bold"),
           t(20, y + 50, "服务关联角色只能由对应的 AWS 服务扮演，任何账号的 IAM 用户 / 角色都不能扮演；标“可能”的行取决于账号当时的状态，以 AWS 文档为准", 12, c=GRAY)]
    y += 66
    for x, w, head in COLS:
        out += [f'<rect x="{x}" y="{y}" width="{w}" height="28" fill="#e9ebed" stroke="#d1d5db"/>', t(x + 8, y + 19, head, 12.5, "bold")]
    y += 28
    for i, (a, b, c) in enumerate(ROWS):
        if b is None:   # section row
            out += [f'<rect x="20" y="{y}" width="1360" height="26" fill="#f2f8fd" stroke="#d1d5db"/>', t(28, y + 18, a, 12, "bold", "#0972d3")]
            y += 26
            continue
        cells = [wrap(v, w) for v, (_, w, _) in zip((a, b, c), COLS)]
        rh = max(len(x) for x in cells) * 16 + 12
        for (x, w, _), lines, v in zip(COLS, cells, (a, b, c)):
            out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{rh}" fill="{"#fff" if i % 2 else "#fafafa"}" stroke="#d1d5db"/>')
            color = RED if "AdministratorAccess" in v and x == 860 else "#16191f"
            for j, ln in enumerate(lines):
                out.append(t(x + 8, y + 19 + j * 16, ln, 11.5, "normal", color))
        y += rh
    out.append("</g>")
    H = y + 24
    svg = re.sub(r'(<svg[^>]*?) width="1400" height="\d+" viewBox="0 0 1400 \d+"', rf'\1 width="1400" height="{H}" viewBox="0 0 1400 {H}" data-base-height="{base}"', svg, count=1)
    svg = re.sub(r' data-base-height="\d+" data-base-height="\d+"', f' data-base-height="{base}"', svg)
    svg = svg.replace('<rect width="1400" height="' + str(base) + '" fill="#ffffff"/>', f'<rect width="1400" height="{H}" fill="#ffffff"/>')
    svg = re.sub(r'<rect width="1400" height="\d+" fill="#ffffff"/>', f'<rect width="1400" height="{H}" fill="#ffffff"/>', svg, count=1)
    svg = svg.replace("D. 各资源由谁创建</text>", "D. 各资源由谁创建  ·  E. 组织授权命令与服务关联角色</text>", 1)
    svg = svg.replace("</svg>", "\n".join(out) + "\n</svg>")
    open(SVG, "w", encoding="utf-8").write(svg)
    print(SVG, "height", H)


if __name__ == "__main__":
    main()
