#!/usr/bin/env python3
"""把 markdown 形式的 Requirement 和 Policy 解析成与 YAML 对象相同的内部结构。

分工：
- **frontmatter** 放机器必须读的短字段（ID、Owner、状态、级别、引用）。这些字段短、
  枚举固定，用 YAML 表达没有负担，而且解析稳定。
- **正文** 放散文（预期行为、规则、理由）。这是人写得最多的部分，markdown 才写得动。

解析结果与 YAML 对象结构完全一致，因此既有的 schema 校验、引用检查、追溯视图
和 spec_revision 摘要都不需要改。
"""

from __future__ import annotations

import re
from typing import Any

FRONTMATTER = re.compile(r"^---\n(.*?)\n---\n?", re.DOTALL)
#: `### AC-01 相同 key 返回首次订单 ID` —— 验收条件的局部 ID 与描述。
ACCEPTANCE_HEADING = re.compile(r"^###\s+([A-Z][A-Z0-9]*-[0-9]+)\s+(.+?)\s*$")
BULLET = re.compile(r"^[-*]\s+(.+?)\s*$")

#: 正文里认哪些标题。中英文都接受，避免强迫团队改写既有文档习惯。
SECTION_ALIASES = {
    "behavior": ("预期行为", "行为", "behavior", "expected behavior"),
    "acceptance": ("验收条件", "验收标准", "acceptance", "acceptance criteria"),
    "non_goals": ("非目标", "不做什么", "non-goals", "non goals"),
    "constraints": ("约束", "限制", "constraints"),
    "rule": ("规则", "rule"),
    "rationale": ("理由", "背景", "rationale", "why"),
}


class MarkdownObjectError(Exception):
    """markdown 对象格式错误，用户可修复。"""


def _normalize(title: str) -> str:
    return re.sub(r"[\s:：]+", "", title).strip().lower()


def split_sections(body: str) -> dict[str, list[str]]:
    """按 `## ` 切分正文；`###` 及更深的标题留在所属段落里。"""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in body.splitlines():
        heading = re.match(r"^##\s+(?!#)(.+?)\s*$", line)
        if heading:
            current = _normalize(heading.group(1))
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _section(sections: dict[str, list[str]], field: str) -> list[str] | None:
    for alias in SECTION_ALIASES[field]:
        key = _normalize(alias)
        if key in sections:
            return sections[key]
    return None


def _prose(lines: list[str] | None) -> str:
    if not lines:
        return ""
    return " ".join(line.strip() for line in lines if line.strip())


def _bullets(lines: list[str] | None) -> list[str]:
    if not lines:
        return []
    return [match.group(1) for line in lines if (match := BULLET.match(line.strip()))]


def _acceptance(lines: list[str] | None) -> list[dict[str, str]]:
    """验收条件用 `### AC-01 描述`，每条必须能独立判定。"""
    if not lines:
        return []
    found: list[dict[str, str]] = []
    pending: dict[str, Any] | None = None
    for line in lines:
        heading = ACCEPTANCE_HEADING.match(line.strip())
        if heading:
            if pending:
                found.append(pending)
            pending = {"id": heading.group(1), "description": heading.group(2)}
            continue
        if pending and line.strip():
            # 标题下的续行并入描述，允许一条验收写两行。
            pending["description"] = f"{pending['description']} {line.strip()}"
    if pending:
        found.append(pending)
    return found


def title_of(body: str) -> str:
    for line in body.splitlines():
        heading = re.match(r"^#\s+(?!#)(.+?)\s*$", line)
        if heading:
            return heading.group(1)
    return ""


def parse(content: str, kind: str, source: str) -> dict[str, Any]:
    """markdown -> 与 YAML 对象一致的字典。"""
    match = FRONTMATTER.match(content)
    if not match:
        raise MarkdownObjectError(
            f"{source}: 缺少 YAML frontmatter。"
            "正式对象必须以 --- 包裹的元数据开头，否则无法与普通文档区分。")
    try:
        import yaml
        meta = yaml.safe_load(match.group(1))
    except Exception as error:  # noqa: BLE001
        raise MarkdownObjectError(f"{source}: frontmatter 不是合法 YAML：{error}") from error
    if not isinstance(meta, dict):
        raise MarkdownObjectError(f"{source}: frontmatter 顶层必须是映射。")

    body = content[match.end():]
    sections = split_sections(body)
    data: dict[str, Any] = {"schema_version": 1, **meta}
    data.setdefault("title", title_of(body))

    if kind == "requirement":
        data["behavior"] = data.get("behavior") or _prose(_section(sections, "behavior"))
        data["acceptance"] = data.get("acceptance") or _acceptance(_section(sections, "acceptance"))
        data["non_goals"] = data.get("non_goals") or _bullets(_section(sections, "non_goals"))
        data["constraints"] = data.get("constraints") or _bullets(_section(sections, "constraints"))
        data.setdefault("policies", [])
    elif kind == "policy":
        data["rule"] = data.get("rule") or _prose(_section(sections, "rule"))
        data.setdefault("enforcement", {})
        data.setdefault("scope", [])
    return data


def is_markdown_object(path_name: str) -> bool:
    return path_name.lower().endswith(".md")


# --- 生成骨架 ---------------------------------------------------------------

def requirement_skeleton(object_id: str, title: str, owner: str, placeholder: str) -> str:
    return "\n".join([
        "---",
        f"id: {object_id}",
        f"owner: {owner}",
        "status: draft          # draft → accepted → deprecated；Agent 起草不得自行改为 accepted",
        "policies: []",
        "---",
        "",
        f"# {title}",
        "",
        "## 预期行为",
        "",
        f"{placeholder}：只写**外部可观察**的行为，不写实现细节。",
        "",
        "## 验收条件",
        "",
        "每条用 `### <AC-ID> <描述>`，必须能独立判定通过与否。",
        "Evidence 用 `" + object_id + "#AC-01` 这样的形式引用它们。",
        "",
        f"### AC-01 {placeholder}",
        "",
        "## 非目标",
        "",
        f"- {placeholder}：明确本次不做什么，避免被当成已交付。",
        "",
        "## 约束",
        "",
        f"- {placeholder}：接口契约正本位置、依赖的外部系统等；没有就删掉本节。",
        "",
    ])


def policy_skeleton(object_id: str, title: str, owner: str, placeholder: str) -> str:
    return "\n".join([
        "---",
        f"id: {object_id}",
        f"owner: {owner}",
        "status: draft          # 未经 Owner 批准的规则不能作为生效门禁",
        "level: MUST            # MUST | SHOULD | MAY",
        "severity: medium       # high | medium | low",
        "scope:",
        # frontmatter 是 YAML：[待确认] 不加引号会被解析成 flow sequence（列表），
        # 于是每个生成的骨架都 schema 非法。
        f'  - "{placeholder}"     # 适用路径，例如 proto/**',
        "enforcement:",
        "  type: manual_review  # automated | manual_review | advisory",
        f'  reviewer: "{placeholder}"',
        "  criteria:",
        f'    - "{placeholder}"',
        "---",
        "",
        f"# {title}",
        "",
        "## 规则",
        "",
        f"{placeholder}：一句话、可判定。做不到可判定就说明这条还不适合当规则。",
        "",
        "## 理由",
        "",
        f"{placeholder}：为什么需要这条；没有理由的规则会被绕过。",
        "",
    ])


# --- YAML 对象 -> markdown ---------------------------------------------------

#: frontmatter 只放机器必须读的短字段；其余内容进正文。
FRONTMATTER_FIELDS = {
    "requirement": ("id", "owner", "status", "policies"),
    "policy": ("id", "owner", "status", "level", "severity", "scope", "enforcement"),
}


def to_markdown(data: dict[str, Any], kind: str) -> str:
    """把 YAML 形式的 Requirement / Policy 转成 markdown，内容不增不减。

    迁移会改变文件内容，因此 spec_revision 必然变化、已有 Evidence 会变 stale——
    这是正确行为，迁移后必须重新运行验证生成证据，不能手工改摘要蒙混过去。
    """
    import yaml
    meta = {field: data[field] for field in FRONTMATTER_FIELDS[kind] if field in data}
    front = yaml.safe_dump(meta, allow_unicode=True, sort_keys=False, width=100).rstrip()
    lines = ["---", front, "---", "", f"# {data.get('title', '')}", ""]

    if kind == "requirement":
        lines += ["## 预期行为", "", str(data.get("behavior", "")), ""]
        lines += ["## 验收条件", ""]
        for item in data.get("acceptance", []) or []:
            if isinstance(item, dict) and item.get("id"):
                lines.append(f"### {item['id']} {item.get('description', '')}")
        lines.append("")
        for field, heading in (("non_goals", "非目标"), ("constraints", "约束")):
            values = data.get(field) or []
            if values:
                lines += [f"## {heading}", ""]
                lines += [f"- {value}" for value in values]
                lines.append("")
    else:
        lines += ["## 规则", "", str(data.get("rule", "")), ""]
    return "\n".join(lines)
