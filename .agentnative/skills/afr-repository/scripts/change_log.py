"""变更片段、根 CHANGELOG 近期视图与月度归档。"""
from __future__ import annotations

from datetime import date
import hashlib
import re
from pathlib import Path
from typing import Any

import yaml
import json
import jsonschema

import distribution
import object_store
import safe_io

RULE_ID = "CHK-ENTRY-006"
FRAGMENT_TYPES = ("feature", "fix", "architecture", "other")
TYPE_TITLES = {
    "feature": "新增",
    "fix": "修复",
    "architecture": "架构与工程",
    "other": "其他",
}
BEGIN = "<!-- agent-friendly:changelog:begin -->"
END = "<!-- agent-friendly:changelog:end -->"
# 月度归档中每个条目的台账标记：片段相对路径 + 文件字节摘要，作为续跑与晚到判断的稳定 ID。
MARKER = re.compile(r"<!-- afr-fragment: (.+?) sha256:([0-9a-f]{64}) -->")
LATE_HEADING = "## 补录：晚到的已合并变更"
SCHEMA = distribution.ROOT / "schemas/change-fragment.schema.json"


def resolve(repo: Path, manifest: dict | None = None) -> dict[str, Any]:
    configured = (manifest or {}).get("change_log")
    if configured:
        target = dict(configured)
    elif (repo / ".changeset/config.json").is_file():
        target = {"mechanism": "changesets", "path": ".changeset"}
    elif (repo / "pyproject.toml").is_file() and "[tool.towncrier]" in (repo / "pyproject.toml").read_text():
        target = {"mechanism": "towncrier", "path": "pyproject.toml"}
    else:
        candidates = ("CHANGELOG.md", "CHANGELOG.rst", "CHANGELOG", "CHANGES.md", "CHANGES.rst", "HISTORY.md", "docs/CHANGELOG.md")
        target = {"mechanism": "changelog", "path": next((name for name in candidates if (repo / name).is_file()), "CHANGELOG.md")}
    object_store.inside(repo, target["path"])
    if target["mechanism"] == "fragments":
        target.setdefault("output", "CHANGELOG.md")
        target.setdefault("archive", {"directory": "docs/changelog", "strategy": "monthly"})
        object_store.inside(repo, target["output"])
        object_store.inside(repo, target["archive"]["directory"])
    return target


def instructions(target: dict[str, Any]) -> str:
    mechanism, path = target["mechanism"], target["path"]
    if mechanism == "fragments":
        archive = target["archive"]["directory"]
        output = target["output"]
        destination = (
            f"功能分支或 PR 只在 {path} 新增独立变更片段，不直接修改 {output}；"
            # 不假定定时任务存在：多数仓库没有配置，写“由定时任务汇总”会让 Agent 以为无需动手。
            f"片段合并到 main/master 后，在主分支运行 `agent-friendly-repo archive-changelog` 汇总近期视图"
            f"并按月归档到 {archive}/YYYY-MM.md；已配置定时任务时由它执行。"
        )
    else:
        destination = {
            "changelog": f"更新 {path} 的 Unreleased（或既有等价未发布区），沿用原有格式。",
            "changesets": f"按 {path} 的 Changesets 约定新增变更片段，由发布流程汇总；不要另建 CHANGELOG 副本。",
            "towncrier": f"读取 {path} 中的 Towncrier 配置，按配置目录新增片段，由发布流程汇总；不要另建 CHANGELOG 副本。",
        }[mechanism]
    return "\n".join([
        "## 关键任务与变更记录", "", destination, "",
        "- 完成新增能力、行为变化、重要 bug 修复，或影响架构、依赖、构建和验证流程的任务时记录。",
        "- 调研或评审形成重要结论时，写摘要并链接报告或 ADR；未完成任务留在任务台账。",
        "- 每条写明变更内容与原因、影响范围、实际验证结果和已知限制。",
        "- 按需关联已有 Requirement、ADR、Delivery 或真实文件与测试入口，不为变更记录额外创建 Evidence，不编造 ID、验证结果或链接。",
        "- 同一逻辑变更持续完善一个片段；纯格式调整、命令流水、重复执行不逐条记录。",
        "- 归档只处理已合并到主分支的完整月份；根 CHANGELOG 永远保留，归档不表示已发布。",
        "- 保留已有历史，不覆盖月度归档；不记录密钥、令牌或个人数据。",
        "- 交付说明指出记录位置；无需记录时说明原因。这里是协作约定，不是自动完整性证明。",
    ])


def skeleton() -> str:
    return "# 变更记录\n\n记录关键变更；历史由人和 Agent 共同维护。\n\n## Unreleased\n\n<!-- 尚无条目；只记录实际完成且有依据的变化。 -->\n"


def fragments_skeleton(archive_directory: str) -> str:
    return (
        "# 变更片段\n\n功能分支或 PR 每项重要变更新增一个 YAML 片段；不要直接修改根 CHANGELOG。\n"
        "片段合并到主分支后，由 `agent-friendly-repo archive-changelog` 汇总。\n"
        f"已结束月份归档到 `{archive_directory}/YYYY-MM.md`。\n"
    )


def _slug(value: str) -> str:
    result = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return result[:48] or "change"


def create_fragment(repo: Path, target: dict[str, Any], *, change_type: str, summary: str, reason: str,
                    impacts: list[str], verification: list[str], limitations: list[str],
                    references: list[str], changed_on: str | None = None, slug: str | None = None) -> dict[str, Any]:
    if target["mechanism"] != "fragments":
        raise ValueError("new-change 需要 Manifest change_log.mechanism=fragments")
    if change_type not in FRAGMENT_TYPES:
        raise ValueError(f"未知变更类型：{change_type}")
    try:
        actual_date = date.fromisoformat(changed_on) if changed_on else date.today()
    except ValueError as error:
        raise ValueError("--date 必须是 YYYY-MM-DD") from error
    document = {
        "schema_version": 1,
        "date": actual_date.isoformat(),
        "type": change_type,
        "summary": summary,
        "reason": reason,
        "impact": impacts,
        "verification": verification,
        "limitations": limitations,
        "references": references,
    }
    filename = f"{actual_date.strftime('%Y%m%d')}-{_slug(slug or summary)}.{change_type}.yaml"
    relative = str(Path(target["path"]) / filename)
    safe_io.create(repo, relative, yaml.safe_dump(document, allow_unicode=True, sort_keys=False, width=100))
    return {"kind": "change-fragment", "status": "created", "path": relative, "change": document}


def _fragment_paths(repo: Path, target: dict[str, Any]) -> list[Path]:
    directory = object_store.inside(repo, target["path"])
    if not directory.is_dir():
        # 读取失败不能当成“没有内容”：否则会把根 CHANGELOG 近期视图改写成空。
        raise ValueError(f"变更片段目录不存在：{target['path']}；请检查 Manifest change_log.path")
    return sorted(directory.glob("*.yaml"))


def _load_fragment(repo: Path, path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ValueError(f"变更片段 YAML 无法解析：{path.relative_to(repo)}：{error}") from error
    if not isinstance(data, dict):
        raise ValueError(f"变更片段必须是对象：{path.relative_to(repo)}")
    try:
        jsonschema.validate(data, json.loads(SCHEMA.read_text(encoding="utf-8")))
    except jsonschema.ValidationError as error:
        location = ".".join(str(part) for part in error.absolute_path) or "<root>"
        raise ValueError(f"变更片段 Schema 无效 {path.relative_to(repo)}:{location}：{error.message}") from error
    try:
        actual_date = date.fromisoformat(str(data["date"]))
    except ValueError as error:
        raise ValueError(f"变更片段 date 必须是 YYYY-MM-DD：{path.relative_to(repo)}") from error
    if data["type"] not in FRAGMENT_TYPES:
        raise ValueError(f"变更片段 type 无效：{path.relative_to(repo)}")
    data["date"] = actual_date.isoformat()
    return data


def is_change_fragment(repo: Path, manifest: dict | None, path: Path) -> bool:
    """只把声明目录下符合片段契约的文件视为变更记录。"""
    target = (manifest or {}).get("change_log")
    if not isinstance(target, dict) or target.get("mechanism") != "fragments":
        return False
    directory = target.get("path")
    if not isinstance(directory, str) or path.parent != repo / directory or path.suffix != ".yaml":
        return False
    try:
        _load_fragment(repo, path)
    except (ValueError, OSError):
        return False
    return True


def _load_fragments(repo: Path, target: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(str(path.relative_to(repo)), _load_fragment(repo, path)) for path in _fragment_paths(repo, target)]


def fragment_problems(repo: Path, target: dict[str, Any]) -> list[dict[str, str]]:
    """只读校验全部片段并逐个收集问题，让坏片段在合并前暴露，而不是等到月度归档才整体失败。"""
    if target["mechanism"] != "fragments":
        return []
    try:
        paths = _fragment_paths(repo, target)
    except ValueError as error:
        return [{"path": target["path"], "message": str(error)}]
    problems = []
    for path in paths:
        try:
            _load_fragment(repo, path)
        except ValueError as error:
            problems.append({"path": str(path.relative_to(repo)), "message": str(error)})
    return problems


def _render_entries(items: list[tuple[str, dict[str, Any]]], heading_level: int = 3,
                    markers: dict[str, str] | None = None) -> str:
    """渲染条目；传入 markers（路径 -> sha256）时为每个条目附加不可见台账标记，仅用于月度归档。"""
    lines: list[str] = []
    for change_type in FRAGMENT_TYPES:
        selected = [(path, item) for path, item in items if item["type"] == change_type]
        if not selected:
            continue
        lines += [f"{'#' * heading_level} {TYPE_TITLES[change_type]}", ""]
        for path, item in selected:
            lines.append(f"- {item['summary']}（{item['reason']}）")
            if item["impact"]:
                lines.append(f"  - 影响：{'；'.join(item['impact'])}")
            if item["verification"]:
                lines.append(f"  - 验证：{'；'.join(item['verification'])}")
            if item["limitations"]:
                lines.append(f"  - 限制：{'；'.join(item['limitations'])}")
            if item["references"]:
                lines.append(f"  - 关联：{'；'.join(item['references'])}")
            if markers is not None:
                lines.append(f"  <!-- afr-fragment: {path} sha256:{markers[path]} -->")
        lines.append("")
    return "\n".join(lines).rstrip()


def _managed_recent(items: list[tuple[str, dict[str, Any]]], archive_directory: str) -> str:
    grouped: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for path, item in items:
        grouped.setdefault(item["date"][:7], []).append((path, item))
    lines = [BEGIN, "## 近期已合并变更", ""]
    if not grouped:
        lines.append("当前没有待归档的已合并变更片段。")
    for month in sorted(grouped, reverse=True):
        lines += [f"### {month}", "", _render_entries(grouped[month], 4), ""]
    lines += [f"历史按月归档于 [{archive_directory}/]({archive_directory}/)。", END]
    return "\n".join(lines).rstrip()


def _upsert_managed(original: str, body: str) -> str:
    if BEGIN not in original and END not in original:
        return original.rstrip() + "\n\n" + body + "\n"
    if original.count(BEGIN) != 1 or original.count(END) != 1 or original.index(BEGIN) > original.index(END):
        raise ValueError("CHANGELOG 的 agent-friendly 管理锚点损坏")
    start, finish = original.index(BEGIN), original.index(END) + len(END)
    return original[:start] + body + original[finish:]


def _digest(repo: Path, relative: str) -> str:
    return hashlib.sha256(object_store.inside(repo, relative).read_bytes()).hexdigest()


def _legacy_archive(month: str, items: list[tuple[str, dict[str, Any]]]) -> str:
    """无台账标记的旧格式月度归档内容，用于识别旧版本中断后的续跑。"""
    return f"# {month} 变更归档\n\n{_render_entries(items)}\n"


def _month_archive(month: str, own: list[tuple[str, dict[str, Any]]], late: list[tuple[str, dict[str, Any]]],
                   markers: dict[str, str]) -> str:
    parts = [f"# {month} 变更归档", ""]
    if own:
        parts += [_render_entries(own, 3, markers), ""]
    if late:
        parts += [LATE_HEADING, "", "以下片段在所属月份归档后才合并，按原始月份补录；原月份归档保持不变。", ""]
        grouped: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for entry in late:
            grouped.setdefault(entry[1]["date"][:7], []).append(entry)
        for original in sorted(grouped):
            parts += [f"### {original}", "", _render_entries(grouped[original], 4, markers), ""]
    return "\n".join(parts).rstrip() + "\n"


def archive(repo: Path, target: dict[str, Any], through: str | None = None,
            today: date | None = None) -> dict[str, Any]:
    if target["mechanism"] != "fragments":
        raise ValueError("archive-changelog 需要 Manifest change_log.mechanism=fragments")
    today = today or date.today()
    default_through = date(today.year - (today.month == 1), 12 if today.month == 1 else today.month - 1, 1).strftime("%Y-%m")
    cutoff = through or default_through
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", cutoff):
        raise ValueError("--through 必须是 YYYY-MM")
    items = _load_fragments(repo, target)
    due = [(path, item) for path, item in items if item["date"][:7] <= cutoff]
    remaining = [(path, item) for path, item in items if item["date"][:7] > cutoff]
    digests = {path: _digest(repo, path) for path, _ in due}
    archive_dir = target["archive"]["directory"]

    def archive_path(month: str) -> str:
        return str(Path(archive_dir) / f"{month}.md")

    # 台账：所有已有月度归档里的 (片段路径, 摘要) 标记。晚到片段可能补录在别的月份，所以不只看所属月份。
    directory = object_store.inside(repo, archive_dir)
    existing_text: dict[str, str] = {}
    if directory.is_dir():
        for path in sorted(directory.glob("*.md")):
            existing_text[str(path.relative_to(repo))] = path.read_text(encoding="utf-8")
    recorded = {(match.group(1), match.group(2)) for text in existing_text.values() for match in MARKER.finditer(text)}

    by_month: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for entry in due:
        by_month.setdefault(entry[1]["date"][:7], []).append(entry)
    fresh: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    resumed: list[str] = []
    late: list[tuple[str, dict[str, Any]]] = []
    for month in sorted(by_month):
        relative = archive_path(month)
        if relative not in existing_text and not object_store.inside(repo, relative).exists():
            fresh[month] = by_month[month]
            continue
        # 旧格式（无标记）归档与本月片段按旧格式渲染完全一致：旧版本在删除片段前中断，视为续跑。
        legacy_match = existing_text.get(relative) == _legacy_archive(month, by_month[month])
        for path, item in by_month[month]:
            if legacy_match or (path, digests[path]) in recorded:
                resumed.append(path)
            else:
                late.append((path, item))

    cutoff_archive = archive_path(cutoff)
    cutoff_exists = cutoff_archive in existing_text or object_store.inside(repo, cutoff_archive).exists()
    deferred: list[tuple[str, dict[str, Any]]] = []
    if late and cutoff_exists:
        # 截止月份归档已存在（同一期重跑）：不改写历史，晚到片段留到下一期补录。
        deferred, late = late, []
    plans: dict[str, str] = {}
    for month, own in fresh.items():
        plans[archive_path(month)] = _month_archive(month, own, late if month == cutoff else [], digests)
    if late and cutoff not in fresh:
        plans[cutoff_archive] = _month_archive(cutoff, [], late, digests)

    created: list[str] = []
    for relative in sorted(plans):
        safe_io.create(repo, relative, plans[relative])
        created.append(relative)
    output = target["output"]
    output_path = object_store.inside(repo, output)
    kept = sorted(remaining + deferred, key=lambda entry: entry[0])
    before = output_path.read_text(encoding="utf-8") if output_path.exists() else "# 变更记录\n"
    after = _upsert_managed(before, _managed_recent(kept, archive_dir))
    if not output_path.exists():
        safe_io.create(repo, output, after)
    elif after != before:
        safe_io.replace(repo, output, after, before)
    written = [path for month in sorted(fresh) for path, _ in fresh[month]] + [path for path, _ in late]
    # 确认归档落地后才删除片段；中断后续跑靠台账标记识别为 resumed，不会重复发布。
    for relative in written + resumed:
        object_store.inside(repo, relative).unlink()
    deferred_reason = f"截止月份归档 {cutoff_archive} 已存在，不改写已有归档；下一期归档时补录"
    return {
        "kind": "changelog-archive", "status": "updated", "through": cutoff,
        "output": output, "archives_created": created,
        "fragments_archived": sorted(written),
        "fragments_resumed": sorted(resumed),
        "fragments_late": [
            {"path": path, "month": item["date"][:7], "archive": cutoff_archive} for path, item in late
        ],
        "fragments_deferred": [
            {"path": path, "month": item["date"][:7], "reason": deferred_reason} for path, item in deferred
        ],
        "fragments_remaining": [path for path, _ in kept],
    }
