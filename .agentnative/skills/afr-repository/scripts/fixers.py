#!/usr/bin/env python3
"""Agent Ready 修复器：把检查结果转成可审阅、可幂等应用的写入动作。

安全模型：
- create 只在文件不存在时排他写入，永不覆盖。
- append 在 agent-ready 锚点段落内写入，重跑只更新不重复追加；begin 标记记下正文摘要，
  锚点内被人改过（摘要对不上）时拒绝覆盖并降级为 manual，除非 --force。
- patch 只改结构化字段，且原文件带注释时降级为 manual，避免注释丢失。
- manual 永不自动写入。
- 任何写入之前整体预检；任一前置条件不满足就一个字节都不写。写到一半失败则停在第一处，
  已写入的动作照样标记 applied，报告可追溯。
任何模式都不提交、不推送、不操作远程。
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import stat
import shlex
import subprocess
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Callable

import commands_detect
import md_objects
import change_log
import agents_content
import anchors
import object_store
import ownership
import safe_io
import startup

PLACEHOLDER = "[待确认]"
MODE_ALLOWED_KINDS = {
    "fast": {"create", "append"},
    "standard": {"create", "append", "patch"},
    "deep": {"create", "append", "patch"},
}
# 忽略规则只有一份事实源：detector 判断缺什么，fixer 补什么，
# 两处各存一份会出现"检查说已覆盖、修复却一直想补"的不收敛。
import agent_ready as _agent_ready

SECRET_IGNORE_PATTERNS = _agent_ready.SECRET_IGNORE_PATTERNS
SOURCE_DIR_HINTS = ("src", "lib", "cmd", "internal", "pkg", "app", "apps", "services", "packages")


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


@dataclass
class FixAction:
    check_id: str
    kind: str                       # create | append | patch | manual
    path: str
    reason: str
    risk: str = "low"
    content: str | None = None      # create/append/patch 的最终完整文件内容
    diff: str = ""
    note: str = ""                  # 路径冲突改名、降级原因等
    applied: bool = False
    expected: str | None = None
    #: (check_id, 段落正文, 注释风格)。同一文件有多个锚点写入时，
    #: plan 会按顺序重放它们，避免各自基于原始内容计算导致互相覆盖。
    anchor: tuple[str, str, str] | None = None
    #: Manifest 补丁的变换函数。同一文件有多个 patch 时，plan 按顺序重放到同一份文档。
    mutate: Callable[[dict[str, Any]], str | None] | None = None
    #: 锚点自上次 fix 后被人工修改而拒绝覆盖时记下的摘要差异；报告据此始终列入人工处置。
    drift: anchors.Drift | None = None

    def as_dict(self) -> dict[str, Any]:
        result = {
            "check_id": self.check_id, "kind": self.kind, "path": self.path,
            "reason": self.reason, "risk": self.risk, "diff": self.diff,
            "note": self.note, "applied": self.applied,
        }
        if self.drift:
            result["anchor_drift"] = {"anchor": self.drift.anchor, "recorded": f"sha256:{self.drift.recorded}",
                                      "current": f"sha256:{self.drift.current}"}
        return result


@dataclass
class FixContext:
    repo: Path
    mode: str
    ctx: Any                        # agent_ready.RepoContext
    results: dict[str, dict[str, Any]]
    template_root: Path
    conflicts: list[dict[str, str]] = field(default_factory=list)
    #: --force：锚点内的人工修改也以生成内容覆盖。默认拒绝覆盖并转人工处置。
    force: bool = False


#: 这些 fixer 产出的是**派生内容**（锚点段落、目录树、待办快照）。
#: 派生内容会随模板和仓库状态变化，必须无条件重算——只在检查失败时才跑的话，
#: 检查一旦通过就永远不再刷新，模板更新传不到已接入的仓库。
REFRESH_FIXERS = {"CHK-ENTRY-007", "CHK-ENTRY-006", "CHK-ENTRY-009", "CHK-CI-003", "CHK-NAV-005", "CHK-ENV-003", "CHK-ENV-004", "CHK-ENTRY-003", "CHK-ENTRY-004", "CHK-SAFE-001", "CHK-NAV-003", "CHK-NAV-004"}


def inactive(result: dict[str, Any]) -> bool:
    """既不修复也不刷新的检查：不适用、已豁免，或可选检查组未开启（evaluate 报 skipped 且带 opt_in）。

    当前模式不评估的检查根本不在结果里，同样不碰——plan 与 apply 后的刷新共用这一口径。
    detector 自己报的 skipped 不算：例如待办按另一模式生成、无法比对指纹时，重新生成正是它的处置方式。
    """
    status = result["status"]
    return status in {"not_applicable", "waived"} or (
        status == "skipped" and bool((result.get("detail") or {}).get("opt_in")))


FIXERS: dict[str, Callable[[FixContext], FixAction | None]] = {}


def fixer(check_id: str) -> Callable[[Callable[[FixContext], FixAction | None]], Callable[[FixContext], FixAction | None]]:
    def register(function: Callable[[FixContext], FixAction | None]) -> Callable[[FixContext], FixAction | None]:
        FIXERS[check_id] = function
        return function
    return register


# --- 路径与锚点 -------------------------------------------------------------

def anchor_pair(check_id: str, comment: str = "md") -> tuple[str, str]:
    """旧格式（不带摘要）的 begin/end 标记，只用于给人看的接管指引和兼容样例。

    写入一律走 upsert_anchor / anchors.block，判断锚点是否存在用 anchors.has_begin——
    新写入的 begin 带摘要，拿这里的字符串做子串判断会认不出新格式。
    """
    return anchors.legacy_begin(check_id, comment), anchors.end_marker(check_id, comment)


def owns_file(path: Path) -> bool:
    return "agent-ready:begin" in read_text(path)


def record_conflict(fix: FixContext, conflict: dict[str, str]) -> None:
    """同一冲突只记一次：同一个 fixer 在一次 fix 里会被计划、待办复用的计划和刷新阶段各调用一遍。"""
    if conflict not in fix.conflicts:
        fix.conflicts.append(conflict)


def resolve_target(fix: FixContext, preferred: str, alternates: tuple[str, ...] = ()) -> tuple[str, str]:
    """按 kit 标准路径优先；已被他人占用时换名，并记录冲突说明。"""
    target = fix.repo / preferred
    if not target.exists() or owns_file(target):
        return preferred, ""
    for alternate in alternates:
        if not (fix.repo / alternate).exists():
            note = f"{preferred} 已存在且不是本工具生成，改用 {alternate}；请人工判断两者职责是否重复。"
            record_conflict(fix, {"preferred": preferred, "chosen": alternate, "reason": "路径被占用"})
            return alternate, note
    return preferred, f"{preferred} 已存在且没有可用备选名，跳过写入。"


AnchorError = anchors.AnchorError


def upsert_anchor(existing: str, check_id: str, body: str, comment: str = "md") -> str:
    """把 body 写进锚点段落并在 begin 标记记下摘要；已有锚点则整段替换，保证幂等。

    这里只算"应该是什么"；锚点内的人工修改由 guard_drift 在写入前统一拦下，
    所以 scan 侧复用它计算期望内容时不受 --force 影响。
    """
    return anchors.upsert(existing, check_id, body, comment)


def make_diff(repo: Path, relative: str, new_content: str) -> str:
    path = repo / relative
    before = read_text(path).splitlines(keepends=True) if path.is_file() else []
    after = new_content.splitlines(keepends=True)
    lines = difflib.unified_diff(before, after, fromfile=f"a/{relative}", tofile=f"b/{relative}", n=2)
    rendered = "".join(lines)
    return rendered if len(rendered) <= 4000 else rendered[:4000] + "\n... (diff 截断)\n"


# --- 事实推断 ---------------------------------------------------------------

CODEOWNERS_PATHS = ownership.CODEOWNERS_PATHS


def infer_owner(fix: FixContext) -> str:
    for name in CODEOWNERS_PATHS:
        for line in read_text(fix.repo / name).splitlines():
            line = line.strip()
            if line and not line.startswith("#") and len(line.split()) >= 2:
                return line.split()[1]
    try:
        result = subprocess.run(["git", "-C", str(fix.repo), "config", "user.name"],
                                capture_output=True, text=True, timeout=5, check=False)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return PLACEHOLDER


def ownership_source(fix: FixContext) -> str | None:
    """返回当前托管平台真正采用的仓库级归属规则入口。"""
    if (commands_detect.detect_hosting_platform(fix.repo) == "codebase"
            and ownership.has_codebase_owners(fix.repo)):
        return ownership.CODEBASE_OWNERS_PATH
    return ownership.find_codeowners(fix.repo)


def infer_modules(fix: FixContext, owner: str) -> list[dict[str, Any]]:
    """从真实存在的源码目录播种模块；职责和边界必须由人确认。"""
    found = [name for name in SOURCE_DIR_HINTS if (fix.repo / name).is_dir()]
    if not found:
        found = [
            entry.name for entry in sorted(fix.repo.iterdir())
            if entry.is_dir() and not entry.name.startswith((".", "_")) and entry.name not in
            {"node_modules", "vendor", "target", "dist", "build", "docs", "test", "tests", "examples", "scripts"}
        ][:3]
    commands = fix.ctx.effective_commands()
    checks = [name for name in ("lint", "test") if commands[name].get("argv")] or ["verify"]
    return [
        {
            "id": re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or "root",
            "path": name,
            "responsibility": PLACEHOLDER,
            "boundaries": [PLACEHOLDER],
            "dependencies": [],
            "owner": owner if owner != PLACEHOLDER else "unresolved",
            "owner_resolution": "resolved" if owner != PLACEHOLDER else "pending_platform_mapping",
            "checks": checks,
        }
        for name in (found or ["."])
    ]


def live_verification(fix: FixContext) -> bool:
    return commands_detect.onboarding_mode(fix.repo, fix.ctx.manifest) == "live"


def manifest_document(fix: FixContext) -> dict[str, Any]:
    owner = infer_owner(fix)
    toolchain = commands_detect.detect_toolchain(fix.repo)
    prerequisites = [f"{name} {version}" for name, version in sorted(toolchain.items())]
    commands = {
        name: {
            "argv": entry["argv"], "required": name == "verify", "source": entry["source"],
            **({"prerequisites": prerequisites} if entry["argv"] and prerequisites else {}),
        }
        for name, entry in fix.ctx.detected.items()
    }
    modules = infer_modules(fix, owner)
    mode = commands_detect.onboarding_mode(fix.repo, fix.ctx.manifest)
    return {
        "schema_version": 1,
        "repository": {
            "id": re.sub(r"[^a-z0-9-]+", "-", fix.repo.name.lower()).strip("-"),
            "name": fix.repo.name,
            # 三态优于占位字符串：机器可读，且不会被误当成已确认事实。
            "owner": owner if owner != PLACEHOLDER else "unresolved",
            "owner_resolution": "resolved" if owner != PLACEHOLDER else "pending_platform_mapping",
            "profile": detect_profile(fix.repo),
            "verification_mode": mode,
        },
        # 既有对象目录优先映射；没有既有约定时才收敛到一个新增顶层目录。
        "sources": {
            **{kind: [] if kind == "evidence" and mode == "live" else [pattern]
               for kind, pattern in object_sources(fix, resolve_engineering_root(fix)[0]).items()},
            "contracts": commands_detect.detect_contracts(fix.repo),
        },
        "modules": modules,
        "commands": commands,
        # 新建时就按模块播种，与 CHK-FEEDBACK-001 的 patch 同一份推导：建成空列表的话，
        # standard 首次接入要第二次 fix 才补上，apply 之后再计划不为空。
        "change_scopes": seed_change_scopes(fix, modules),
        "external_systems": {
            "evidence": [{"type": "ci", "configuration": name, "artifact_resolution": "unresolved"}
                         for name in commands_detect.detect_ci_files(fix.repo)],
            "release": [],
        },
    }


def detect_profile(repo: Path) -> str:
    if (repo / "go.mod").is_file():
        return "service" if (repo / "cmd").is_dir() else "library"
    if (repo / "package.json").is_file():
        package = commands_detect._load_json(repo / "package.json")
        return "library" if package.get("main") or package.get("exports") else "app"
    if (repo / "Cargo.toml").is_file():
        return "library"
    return PLACEHOLDER


def dump_manifest(document: dict[str, Any], as_json: bool) -> str:
    if as_json:
        return json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    import yaml
    return yaml.safe_dump(document, allow_unicode=True, sort_keys=False, width=100)


def manifest_is_json(content: str) -> bool:
    try:
        json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return False
    return True


def has_yaml_comments(content: str) -> bool:
    return any(line.lstrip().startswith("#") for line in content.splitlines())


# --- create 类修复 ----------------------------------------------------------

@fixer("CHK-ENTRY-001")
def _fix_readme(fix: FixContext) -> FixAction | None:
    relative, note = resolve_target(fix, "README.md")
    if (fix.repo / relative).is_file():
        return None
    commands = fix.ctx.effective_commands()
    quick = [(name, " ".join(commands[name]["argv"])) for name in ("bootstrap", "test", "verify")
             if commands[name].get("argv")]
    lines = [f"# {fix.repo.name}", "", f"{PLACEHOLDER}：一句话说明这个项目解决什么问题。", ""]
    if quick:
        width = max(len(rendered) for _, rendered in quick)
        lines += ["## 快速开始", "", "```bash"]
        lines += [f"{rendered:<{width}}  # {name}" for name, rendered in quick]
        lines += ["```", ""]
    lines += ["## 给 Agent 的入口", "", "见 [AGENTS.md](AGENTS.md)。", ""]
    content = "\n".join(lines)
    return FixAction("CHK-ENTRY-001", "create", relative, "缺少人类入口", "low", content, make_diff(fix.repo, relative, content), note)


def agents_command_body(fix: FixContext, names: set[str] | None = None) -> str:
    commands = fix.ctx.effective_commands()
    bound = [(name, entry) for name, entry in commands.items() if entry.get("argv") and (names is None or name in names)]
    if not bound:
        return "本仓库尚未识别出可直接执行的标准命令。"
    lines = ["## 标准命令", "", "```bash"]
    width = max(len(shlex.join(entry["argv"])) for _, entry in bound)
    lines += [f"{shlex.join(entry['argv']):<{width}}  # {name}（来源 {entry['source']}）" for name, entry in bound]
    lines += ["```"]

    toolchain = commands_detect.detect_toolchain(fix.repo)
    if toolchain:
        versions = "，".join(f"{name} {version}" for name, version in sorted(toolchain.items()))
        lines += [
            "",
            f"工具链基线：{versions}。**使用其他版本得到的工具链兼容错误，不得记录为业务验证失败**，"
            "应先对齐版本再重跑。",
        ]

    side_effects = commands_detect.detect_side_effects(fix.repo)
    if side_effects:
        lines += ["", "以下入口会修改工作区，**不能当作只读验证**："]
        lines += [f"- `make {item['target']}`：{item['reason']}。" for item in side_effects]

    generated = commands_detect.detect_generated(fix.repo)
    if generated:
        lines += [
            "",
            "以下是生成物，**不要直接编辑**，只能通过声明的生成流程更新：",
            "",
            "".join(f"`{pattern}` " for pattern in generated).strip() + "。",
        ]
    contracts = commands_detect.detect_contracts(fix.repo)
    if contracts:
        lines += ["", f"接口契约正本：{'、'.join(f'`{item}`' for item in contracts)}；生成文件不是契约正本。"]
    return "\n".join(lines)


def agents_boundary_body() -> str:
    """操作边界。对应 R-09：仓库文字不能自行授予 Agent 权限。"""
    return "\n".join([
        "## 操作边界",
        "",
        "以下动作**必须由人显式发起**，本文件不授予任何一项：",
        "",
        "- 提交、推送、创建远程 PR/MR、打 tag、发布、部署需要用户明确授权。",
        "- 批准需求语义、架构决定、发布风险或规则例外。Agent 可以起草，不能批准自己的产出。",
        "- 修改 CI 配置、密钥、权限规则或生产环境。",
        "",
        "其他边界：",
        "",
        "- 不覆盖已有文件。工作区里的未知改动视为用户改动，必须保留，不得为了整洁清理。",
        "- 不把密钥、令牌或个人数据写进仓库或日志。",
        f"- 无法从仓库事实确认的内容保持 `{PLACEHOLDER}`，不要猜测后当成结论。",
    ])


def agents_change_protocol_body(fix: FixContext) -> str:
    """变更协议。对应 R-02 同生命周期、R-03 明确范围、R-05 状态分离、R-10 验证范围。"""
    manifest_ref = fix.ctx.manifest_relative or "engineering/manifest.yaml"
    return "\n".join([
        "## 修改前确认",
        "",
        f"1. 在 `{manifest_ref}` 找到所属模块，确认它的职责、边界、依赖和 Owner。",
        "2. 读取适用的需求、接口契约、规则和架构决定；不确定语义时问 Owner，不要猜。",
        "3. 确认本次的验收条件、非目标和已知缺口。",
        "",
        "## 验证范围",
        "",
        f"- 迭代中默认按 `{manifest_ref}` 的 `change_scopes` 做定向验证：改了哪些路径就跑哪些检查。",
        "- 全量验证优先由远端 CI 执行，仅在用户或仓库明确要求本地全量时才在本地运行。合并前核对当前提交的 required 检查结果。",
        "- 行为变化和 bug 修复应补对应单元测试；确实不适用时在交付说明中写明原因。",
        "- 出现下列情况时扩大验证到受影响的依赖方：修改共享契约或公共接口、"
        "跨模块行为变化、影响范围无法确定、改动涉及数据迁移或权限。",
        "- 验证结果必须如实报告。命令失败就说失败并附输出，跳过的步骤要说明跳过。",
        "- 日志应能定位关键失败且不得包含敏感信息；复用项目已有日志框架，库代码不要随意打印。",
        "",
        "## 变更说明必须写清",
        "",
        "- 行为变化，以及关联的需求、规则和决策记录。",
        "- 已完成范围、非目标、已知缺口。",
        "- 影响的模块、接口、数据和调用方。",
        "- 规格或契约的更新位置；不适用时说明原因。",
        "- 验证了什么、没验证什么。",
        "",
        "## 状态语义",
        "",
        "实现、验证、发布是三个独立维度，不得合并成一个「完成」：",
        "",
        "- 代码写完 = implemented，**不等于**已验证。",
        "- 检查通过 = verified，且只覆盖实际执行的范围，**不等于**已发布。",
        "- `stale`、`unknown`、`unmanaged`、`incomplete` 都不得表述为完成。",
    ])


def content_action(fix: FixContext, check_id: str, title: str) -> FixAction | None:
    path = fix.repo / "AGENTS.md"
    if not path.is_file():
        return None
    before = read_text(path)
    target = change_log.resolve(fix.repo, fix.ctx.manifest) if check_id == change_log.RULE_ID else None
    body = agents_content.supplement(before, check_id, fix.ctx.manifest_relative or "", target, fix.repo)
    existing_items = agents_content.aspects(agents_content.outside(before, check_id), check_id,
                                           fix.ctx.manifest_relative or "", target, fix.repo)
    if all(item["state"] == "missing" for item in existing_items):
        if target:
            body = change_log.instructions(target)
        elif check_id == "CHK-ENTRY-004":
            body = agents_boundary_body()
    if body and target and target['path'] not in body:
        body = change_log.instructions(target).splitlines()[2] + "\n" + body
    has_anchor = anchors.has_begin(before, check_id)
    if not body and not has_anchor:
        return None
    body = (body if body.startswith("## ") else title + "\n\n" + body) if body else "已有人工段落已覆盖本项要求，无需重复补充。"
    content = upsert_anchor(before, check_id, body)
    if content == before:
        return None
    return FixAction(check_id, "append", "AGENTS.md", "增量补齐缺失内容，复用已有表述", content=content,
                     diff=make_diff(fix.repo, "AGENTS.md", content), anchor=(check_id, body, "md"))


@fixer("CHK-ENTRY-007")
def _fix_agents_guidance(fix: FixContext) -> FixAction | None:
    return content_action(fix, "CHK-ENTRY-007", "## 任务导航与交付指引")


@fixer("CHK-ENTRY-006")
def _fix_change_log(fix: FixContext) -> list[FixAction]:
    target = change_log.resolve(fix.repo, fix.ctx.manifest)
    actions = []
    action = content_action(fix, change_log.RULE_ID, "## 关键任务与变更记录")
    if action:
        actions.append(action)
    path = target["path"]
    if target["mechanism"] == "changelog" and not (fix.repo / path).exists():
        content = change_log.skeleton()
        actions.append(FixAction(change_log.RULE_ID, "create", path,
            "创建未发布变更记录骨架，不编造变更", content=content,
            diff=make_diff(fix.repo, path, content)))
    if target["mechanism"] == "fragments" and not (fix.repo / path).exists():
        relative = str(Path(path) / "README.md")
        content = change_log.fragments_skeleton(target["archive"]["directory"])
        actions.append(FixAction(change_log.RULE_ID, "create", relative,
            "创建变更片段入口，不编造变更", content=content,
            diff=make_diff(fix.repo, relative, content)))
    return actions


@fixer("CHK-ENTRY-002")
def _fix_agents(fix: FixContext) -> FixAction | None:
    relative, note = resolve_target(fix, "AGENTS.md")
    if (fix.repo / relative).is_file():
        return None
    manifest_ref = fix.ctx.manifest_relative or "engineering/manifest.yaml"
    body = "\n".join([
        f"# {fix.repo.name} Agent 指令",
        "",
        "Agent 的短入口。这里只放**导航、可执行命令和操作边界**。",
        "业务规格、接口契约和规则的权威定义在下面列出的位置，本文件不复制它们——"
        "复制会立刻产生第二套事实并和权威定义漂移。",
        "",
        "## 开始前阅读",
        "",
        "- 人类入口：`README.md`",
        f"- 创建或更新 MR 时，{commands_detect.mr_guidance(fix.repo)}",
        f"- 仓库入口清单（模块、Owner、命令、检查范围）：`{manifest_ref}`",
        f"- 权威工程对象位置见该清单的 `sources` 字段；{PLACEHOLDER}：补充本仓库其他必读入口。",
        "",
        anchors.block("CHK-ENTRY-003", agents_command_body(fix)),
        "",
        agents_change_protocol_body(fix),
        upsert_anchor("", change_log.RULE_ID, change_log.instructions(change_log.resolve(fix.repo, fix.ctx.manifest))),
        "",
        anchors.block("CHK-ENTRY-004", agents_boundary_body()),
        "",
    ])
    return FixAction("CHK-ENTRY-002", "create", relative, "缺少 Agent 短入口", "low", body, make_diff(fix.repo, relative, body), note)


@fixer("CHK-NAV-001")
def _fix_manifest(fix: FixContext) -> FixAction | None:
    existing = fix.ctx.manifest_relative
    if existing and fix.ctx.manifest is None and (fix.repo / existing).is_file():
        # Manifest 在、只是解析失败或不符合 Schema。加载顺序固定先读它，另建一份备选位置的 Manifest
        # 永远不会被读到，只会让仓库里出现两份互相矛盾的入口清单。只能由人修正原文件。
        return FixAction("CHK-NAV-001", "manual", existing, f"{existing} 存在但不符合 Schema 或无法解析", "none", None, "",
                         f"按 schemas/manifest.schema.json 修正 {existing}（verify 会列出具体问题）后重跑 fix；"
                         "工具不另建第二份 Manifest，也不覆盖这一份。")
    relative, note = resolve_target(fix, "engineering/manifest.yaml", (".agent-friendly/manifest.yaml",))
    if (fix.repo / relative).is_file():
        return None
    content = dump_manifest(manifest_document(fix), as_json=False)
    extra = "模块职责、边界和 Owner 标记为 [待确认]，必须由人确认后才算事实。"
    return FixAction("CHK-NAV-001", "create", relative, "缺少仓库入口清单", "low", content,
                     make_diff(fix.repo, relative, content), (note + " " + extra).strip())


@fixer("CHK-MR-001")
def _fix_stable_entries(fix: FixContext) -> list[FixAction]:
    commands = fix.ctx.effective_commands()
    script_dir = commands_detect.detect_script_dir(fix.repo)   # 复用已有 script/ 或 scripts/，不新建第二个
    verify_argv = commands["verify"].get("argv") or []
    if verify_argv and verify_argv[0] in {"make", "just", "task"}:
        return []                                              # 已有聚合入口，不再加裸脚本
    targets = {
        f"{script_dir}/agent-check": commands["lint"].get("argv") or commands["test"].get("argv") or [],
        f"{script_dir}/agent-verify": verify_argv,
    }
    actions = []
    for relative, argv in targets.items():
        if (fix.repo / relative).is_file():
            continue
        body = " ".join(_quote(part) for part in argv) if argv else 'echo "[agent-ready] 尚未配置该命令" >&2; exit 2'
        content = f"#!/usr/bin/env bash\nset -euo pipefail\n# 稳定入口：底层实现可以改，这条命令路径保持不变。\n{body}\n"
        actions.append(FixAction("CHK-MR-001", "create", relative, "缺少稳定验证入口", "low", content,
                                 make_diff(fix.repo, relative, content)))
    return actions


def _quote(part: str) -> str:
    return part if re.fullmatch(r"[A-Za-z0-9_./=:-]+", part) else "'" + part.replace("'", "'\\''") + "'"


#: 主栈判定顺序：Codebase 的 Go、Python 和 Node 均有已确认配置，混合时优先按 Go 生成。
CI_STACK_MARKERS = (("go.mod", "go"), ("pyproject.toml", "python"), ("package.json", "node"))


@fixer("CHK-CI-001")
def _fix_ci(fix: FixContext) -> FixAction | None:
    import initializer
    forge = commands_detect.detect_forge(fix.repo)
    relative = commands_detect.FORGE_LAYOUT[forge][0]
    stack = next((name for marker, name in CI_STACK_MARKERS if (fix.repo / marker).is_file()), None)
    if stack is None:
        return FixAction("CHK-CI-001", "manual", relative, "无法识别技术栈", "none", None, "",
                         "只为 go、python、node 生成 CI；其他技术栈需人工配置并复用本地验证入口。")
    if forge == "codebase" and stack != "go" and stack not in initializer.CODEBASE_STACK_IMAGE:
        return FixAction("CHK-CI-001", "manual", relative, f"Codebase {stack} 栈缺少已确认镜像", "none", None, "",
                         "请先人工配置可运行的内网镜像及流水线；工具不创建占位 CI。")
    verify_argv = fix.ctx.effective_commands()["verify"].get("argv") or []
    if any(any(char in part for char in "\r\n\0") for part in verify_argv):
        return FixAction("CHK-CI-001", "manual", relative, "verify.argv 包含控制字符", "none", None, "",
                         "移除换行或 NUL 后才能生成 CI。")
    # 与 CHK-MR-001 同一入口：没有聚合命令时它会建 agent-verify，CI 调它才不会与本地分叉。
    verify = (shlex.join(verify_argv) if verify_argv and verify_argv[0] in {"make", "just", "task"}
              else f"bash {commands_detect.detect_script_dir(fix.repo)}/agent-verify")
    content = initializer.ci_workflow(fix.repo.name, stack, forge, verify,
                                      commands_detect.detect_toolchain(fix.repo).get("go"))
    return FixAction("CHK-CI-001", "create", relative, "缺少 CI 配置", "low", content,
                     make_diff(fix.repo, relative, content))


@fixer("CHK-CI-003")
def _fix_ci_reference(fix: FixContext) -> FixAction | None:
    # 刷新路径会无条件调用；没有 CI 时不能写出空引用。
    files = commands_detect.detect_ci_files(fix.repo)
    if not files:
        return _ci_not_executed(fix)
    try:
        for name in files:
            commands_detect.detect_ci_gates(fix.repo, name)
    except Exception:
        return None  # 未知门禁不生成可能误导的入口声明
    return content_action(fix, "CHK-CI-003", "## CI 门禁")


def _ci_not_executed(fix: FixContext) -> FixAction | None:
    """托管平台不执行现有 CI 配置时，锚点如实写明没有生效门禁，不再把那些文件当门禁引用。"""
    ci = commands_detect.classify_ci_files(fix.repo)
    path = fix.repo / "AGENTS.md"
    if not ci["ignored"] or not path.is_file():
        return None
    before = read_text(path)
    body = "\n".join([
        "## CI 门禁",
        "",
        f"- 托管平台为 {ci['platform']}，仓库现有的 CI 配置在该平台不会执行，当前没有生效的 CI 门禁；"
        "合入前须在本地运行 Manifest 中 required 的验证命令。补齐该平台的流水线后再按其门禁执行。",
    ])
    content = upsert_anchor(before, "CHK-CI-003", body)
    if content == before:
        return None
    return FixAction("CHK-CI-003", "append", "AGENTS.md", "托管平台不执行现有 CI 配置，改写为没有生效门禁的事实",
                     content=content, diff=make_diff(fix.repo, "AGENTS.md", content), anchor=("CHK-CI-003", body, "md"))


@fixer("CHK-ENTRY-009")
def _fix_red_lines(fix: FixContext) -> FixAction | None:
    return content_action(fix, "CHK-ENTRY-009", "## 仓库红线与升级")


@fixer("CHK-ENV-003")
def _fix_submodule_init(fix: FixContext) -> FixAction | None:
    # 刷新路径会无条件调用；没有子模块时不写。
    if not commands_detect.detect_submodules(fix.repo):
        return None
    return content_action(fix, "CHK-ENV-003", "## 子模块初始化")


@fixer("CHK-ENV-004")
def _fix_quick_start(fix: FixContext) -> FixAction | None:
    # 只写 Markdown README；按锚点外的人工内容判断缺口，补全时给出完整有序的启动步骤。
    relative = startup.readme_path(fix.repo)
    if relative != "README.md":
        return None
    before = read_text(fix.repo / relative)
    commands = fix.ctx.effective_commands()
    items = startup.plan(fix.repo, fix.ctx.manifest, commands, exclude_anchor="CHK-ENV-004")["steps"]
    has_anchor = anchors.has_begin(before, "CHK-ENV-004")
    if all(item["state"] == "satisfied" for item in items) and not has_anchor:
        return None
    body = (startup.quick_start(fix.repo, fix.ctx.manifest, commands)
            if any(item["state"] == "missing" for item in items) else "已有人工段落已覆盖本项要求，无需重复补充。")
    content = upsert_anchor(before, "CHK-ENV-004", body)
    if content == before:
        return None
    return FixAction("CHK-ENV-004", "append", relative, "按 Manifest 补齐从 clone 到首次反馈的启动步骤", content=content,
                     diff=make_diff(fix.repo, relative, content), anchor=("CHK-ENV-004", body, "md"))


@fixer("CHK-NAV-005")
def _fix_routes(fix: FixContext) -> FixAction | None:
    path = fix.repo / "AGENTS.md"
    modules = (fix.ctx.manifest or {}).get("modules")
    if not path.is_file() or not isinstance(modules, list):
        return None
    before = read_text(path)
    items = agents_content.routes(agents_content.outside(before, "CHK-NAV-005"), modules, fix.repo)
    has_anchor = anchors.has_begin(before, "CHK-NAV-005")
    pending = [item for item in items if item["state"] == "missing"]
    if not pending and not has_anchor:
        return None
    body = route_table(fix, modules, pending) if pending else "已有人工段落已覆盖本项要求，无需重复补充。"
    content = upsert_anchor(before, "CHK-NAV-005", body)
    if content == before:
        return None
    return FixAction("CHK-NAV-005", "append", "AGENTS.md", "按 Manifest 模块补齐改动路径路由", content=content,
                     diff=make_diff(fix.repo, "AGENTS.md", content), anchor=("CHK-NAV-005", body, "md"))


def route_table(fix: FixContext, modules: list[Any], pending: list[dict[str, Any]]) -> str:
    """路由只从 Manifest 派生：路径、职责、登记文档和模块检查。占位内容不写进入口。"""
    manifest_ref = fix.ctx.manifest_relative or "engineering/manifest.yaml"
    commands = fix.ctx.effective_commands()
    by_id = {str(module.get("id", module.get("path"))): module for module in modules if isinstance(module, dict)}
    rows = []
    for item in pending:
        module = by_id.get(item["id"], {})
        responsibility = str(module.get("responsibility") or "")
        if not responsibility or PLACEHOLDER in responsibility:
            responsibility = f"待确认，见 `{manifest_ref}`"
        docs = "、".join(f"[{doc}]({doc})" for doc in item["docs"]) or "未登记（在模块的 `docs` 中补充）"
        checks = "、".join(f"`{shlex.join(commands[name]['argv'])}`" if commands.get(name, {}).get("argv")
                          else f"`{name}`" for name in module.get("checks") or []) or "—"
        rows.append(f"| `{item['path'].strip('/')}/` | {responsibility} | {docs} | {checks} |")
    return "\n".join([
        "## 按改动路径导航",
        "",
        "改动命中哪一行，就先读该行资料，完成前跑该行检查；一次改动可以命中多行。",
        "",
        "| 改动路径 | 职责 | 先读 | 完成前检查 |",
        "|---|---|---|---|",
        *rows,
        "",
        f"本表由 `{manifest_ref}` 的 `modules` 派生；新增或调整资料时改 Manifest 的 `docs`，再运行 fix 刷新。",
    ])


@fixer("CHK-MR-002")
def _fix_pr_template(fix: FixContext) -> FixAction | None:
    if commands_detect.mr_templates(fix.repo):
        return None
    preferred = commands_detect.FORGE_LAYOUT[commands_detect.detect_forge(fix.repo)][1]
    relative, note = resolve_target(fix, preferred, ("docs/pull-request-template.md",))
    if (fix.repo / relative).is_file():
        return None
    source = fix.template_root / "pull-request-template.md"
    content = read_text(source) if source.is_file() else _default_pr_template()
    content = content.replace("{{PROJECT_NAME}}", fix.repo.name)
    return FixAction("CHK-MR-002", "create", relative, "缺少 PR 变更契约模板", "low", content,
                     make_diff(fix.repo, relative, content), note)


def _default_pr_template() -> str:
    return "\n".join([
        "## 背景与影响范围", "", "说明原因、行为变化与受影响的调用方。", "",
        "## 验证情况", "", "说明实际检查结果和未覆盖的风险。", "",
    ])


@fixer("CHK-REVIEW-001")
def _fix_review_instructions(fix: FixContext) -> FixAction | None:
    # 评审服务只读根目录这一个文件名，没有备选路径可换；已有文件是人写的评审规则，缺段落只能由人补。
    relative = agents_content.review_rules()["file"]
    if (fix.repo / relative).exists():
        observation = fix.results.get("CHK-REVIEW-001", {}).get("observation") or f"{relative} 缺少评审段落。"
        return FixAction("CHK-REVIEW-001", "manual", relative, observation, "none", None, "",
                         f"{relative} 已存在，create 不覆盖；按观察信息手工补齐缺失段落。")
    source = fix.template_root / "REVIEW.md"
    if not source.is_file():
        return FixAction("CHK-REVIEW-001", "manual", relative, "Kit 安装缺少 REVIEW.md 模板。", "none", None, "",
                         "重新安装 Kit 后重跑 fix；工具不凭空生成评审规则。")
    content = read_text(source).replace("{{PROJECT_NAME}}", fix.repo.name)
    return FixAction("CHK-REVIEW-001", "create", relative, "缺少评审 Agent 的仓库级评审指令", "low", content,
                     make_diff(fix.repo, relative, content), "模板中的 [待确认] 由人按本仓库事实填写。")


# --- append 类修复 ----------------------------------------------------------

@fixer("CHK-ENTRY-003")
def _fix_agents_commands(fix: FixContext) -> FixAction | None:
    path = fix.repo / "AGENTS.md"
    if not path.is_file():
        return None
    before = read_text(path)
    bound = {name: entry for name, entry in fix.ctx.effective_commands().items() if entry.get("argv")}
    items = agents_content.commands(agents_content.outside(before, "CHK-ENTRY-003"), bound)
    missing = {i["id"] for i in items if i["state"] == "missing"}
    if not missing and not anchors.has_begin(before, "CHK-ENTRY-003"):
        return None
    if not bound:
        # 没有任何已绑定命令时如实说明（与新建 AGENTS.md 时写的同一句），不能声称"人工段落已覆盖"。
        body = agents_command_body(fix)
    else:
        body = agents_command_body(fix, missing) if missing else "已有人工段落已覆盖全部绑定命令。"
    content = upsert_anchor(read_text(path), "CHK-ENTRY-003", body)
    if content == read_text(path):
        return None
    return FixAction("CHK-ENTRY-003", "append", "AGENTS.md", "AGENTS.md 缺少可直接执行的标准命令", "low",
                     content, make_diff(fix.repo, "AGENTS.md", content), "写入 agent-ready 锚点段落，重跑只更新不重复追加",
                     anchor=("CHK-ENTRY-003", body, "md"))


@fixer("CHK-ENTRY-004")
def _fix_agents_boundaries(fix: FixContext) -> FixAction | None:
    return content_action(fix, "CHK-ENTRY-004", "## 操作边界")


@fixer("CHK-SAFE-001")
def _fix_gitignore(fix: FixContext) -> FixAction | None:
    path = fix.repo / ".gitignore"
    existing = read_text(path) if path.is_file() else ""
    # 锚点内容会被整段替换，所以必须按"锚点外已有什么"来算缺失。
    # 按整个文件算的话，上一轮写进锚点的规则会在下一轮变成"已存在"而被剔除，
    # 两组规则来回覆盖，既不收敛又会真的丢掉忽略规则。
    outside = anchors.outside(existing, "CHK-SAFE-001", "hash")
    entries = {line.strip() for line in outside.splitlines() if line.strip() and not line.startswith("#")}
    missing = [pattern for pattern in SECRET_IGNORE_PATTERNS if pattern not in entries]
    if not missing:
        return None
    body = "\n".join(["# 密钥、本地环境文件和系统噪音不得进入版本库", *missing])
    content = upsert_anchor(existing, "CHK-SAFE-001", body, comment="hash")
    if content == existing:
        return None                                    # 规则已在锚点内，无需重复写入
    kind = "create" if not path.is_file() else "append"
    return FixAction("CHK-SAFE-001", kind, ".gitignore", f"补充忽略规则：{', '.join(missing)}", "low",
                     content, make_diff(fix.repo, ".gitignore", content),
                     anchor=("CHK-SAFE-001", body, "hash"))


# --- patch 类修复 -----------------------------------------------------------

def _patch_manifest(fix: FixContext, check_id: str, mutate: Callable[[dict[str, Any]], str | None]) -> FixAction | None:
    relative = fix.ctx.manifest_relative
    if not relative:
        return None
    if not isinstance(fix.ctx.manifest, dict):
        # 不符合 Schema 的 Manifest 不进入扫描上下文；在空结构上补字段会覆盖人工内容。
        return FixAction(check_id, "manual", relative, "Manifest 不符合 Schema，无法安全补字段", "none", None, "",
                         "先按 schemas/manifest.schema.json 修正 Manifest，再重跑 fix。")
    path = fix.repo / relative
    original = read_text(path)
    document = json.loads(json.dumps(fix.ctx.manifest))  # 深拷贝，避免污染扫描上下文
    reason = mutate(document)
    if reason is None:
        return None
    if has_yaml_comments(original) and not manifest_is_json(original):
        snippet = dump_manifest(document, as_json=False)
        return FixAction(check_id, "manual", relative, reason, "medium", None, "",
                         "原文件含注释，自动改写会丢失注释；请按以下内容手工合并：\n" + snippet[:1500])
    content = dump_manifest(document, as_json=manifest_is_json(original))
    return FixAction(check_id, "patch", relative, reason, "medium", content, make_diff(fix.repo, relative, content),
                     mutate=mutate)


def _merge_patch_actions(fix: FixContext, actions: list[FixAction]) -> list[FixAction]:
    """同一 Manifest 上的多个 patch 各自基于原文件计算，依次写入时后者会被判为过期计划；
    这里按顺序重放到同一份文档，合成一次写入。"""
    grouped: dict[str, list[FixAction]] = {}
    for action in actions:
        if action.kind == "patch" and action.mutate:
            grouped.setdefault(action.path, []).append(action)
    merged: list[FixAction] = []
    folded: set[int] = set()
    for path, group in grouped.items():
        if len(group) < 2:
            continue
        document = json.loads(json.dumps(fix.ctx.manifest))
        reasons = [reason for action in group if (reason := action.mutate(document))]  # type: ignore[misc]
        content = dump_manifest(document, as_json=manifest_is_json(read_text(fix.repo / path)))
        merged.append(FixAction(
            "+".join(action.check_id for action in group), "patch", path, "；".join(reasons), "medium",
            content, make_diff(fix.repo, path, content), f"合并 {len(group)} 个 Manifest 补丁一次写入，避免互相判为过期",
        ))
        folded.update(id(action) for action in group)
    return [action for action in actions if id(action) not in folded] + merged


def _command_patcher(check_id: str, name: str) -> Callable[[FixContext], FixAction | None]:
    def run(fix: FixContext) -> FixAction | None:
        detected = fix.ctx.detected[name]
        if not detected.get("argv"):
            return None

        def mutate(document: dict[str, Any]) -> str | None:
            commands = document.setdefault("commands", {})
            current = commands.get(name)
            if isinstance(current, dict) and (current.get("argv") or _agent_ready.declared_not_applicable(current)):
                return None
            commands[name] = {"argv": detected["argv"], "required": name == "verify", "source": detected["source"]}
            return f"绑定 {name} 命令：{' '.join(detected['argv'])}（来源 {detected['source']}）"

        return _patch_manifest(fix, check_id, mutate)
    return run


for _check_id, _name in (("CHK-CMD-001", "verify"), ("CHK-CMD-002", "test"),
                         ("CHK-CMD-003", "lint"), ("CHK-CMD-004", "bootstrap")):
    FIXERS[_check_id] = _command_patcher(_check_id, _name)


@fixer("CHK-NAV-002")
def _fix_modules(fix: FixContext) -> FixAction | None:
    def mutate(document: dict[str, Any]) -> str | None:
        modules = document.get("modules")
        if isinstance(modules, list) and modules:
            return None
        document["modules"] = infer_modules(fix, infer_owner(fix))
        return "播种模块声明；职责与边界保持 [待确认]，需人工填写"
    return _patch_manifest(fix, "CHK-NAV-002", mutate)


def seed_change_scopes(fix: FixContext, modules: Any) -> list[dict[str, Any]]:
    """按模块路径推导"改哪里跑什么"。新建 Manifest 与 CHK-FEEDBACK-001 的 patch 共用，两处不能各推一份。"""
    commands = fix.ctx.effective_commands()
    checks = [name for name in ("lint", "test") if commands[name].get("argv")] or ["verify"]
    return [
        {"paths": [f"{module['path'].rstrip('/')}/**"], "checks": checks, "risk": "R2"}
        for module in (modules if isinstance(modules, list) else [])
        if isinstance(module, dict) and module.get("path")
    ]


@fixer("CHK-FEEDBACK-001")
def _fix_change_scopes(fix: FixContext) -> FixAction | None:
    def mutate(document: dict[str, Any]) -> str | None:
        if document.get("change_scopes"):
            return None
        scopes = seed_change_scopes(fix, document.get("modules") or [])
        if not scopes:
            return None
        document["change_scopes"] = scopes
        return f"按模块路径播种 {len(scopes)} 条变更范围到检查的映射"
    return _patch_manifest(fix, "CHK-FEEDBACK-001", mutate)


# --- 计划与应用 -------------------------------------------------------------

def plan(fix: FixContext, only: set[str] | None = None, _skip_snapshot: bool = False) -> list[FixAction]:
    allowed = MODE_ALLOWED_KINDS[fix.mode]
    actions: list[FixAction] = []
    for check_id, result in fix.results.items():
        if only and check_id not in only:
            continue
        # 快照 fixer 需要先知道其余动作的结果，跳过它避免自我递归。
        if _skip_snapshot and check_id == "CHK-NAV-004":
            continue
        if inactive(result):
            continue                                   # 不适用、已豁免或未开启的项，刷新也没有意义
        # 已通过或 detector 自己跳过（无从判断）的检查不修复；派生内容仍要刷新。
        settled = result["status"] in {"passed", "skipped"}
        if settled and check_id not in REFRESH_FIXERS:
            continue
        declared = result.get("fix", "manual")
        function = FIXERS.get(check_id)
        if settled:
            produced = run_fixer(function, fix, check_id, result) if function else None
            if produced:
                actions.extend(produced if isinstance(produced, list) else [produced])
            continue
        if declared == "manual" or function is None:
            actions.append(FixAction(check_id, "manual", (result["paths"] or ["-"])[0],
                                     result["observation"], "none", None, "",
                                     "需要人工决策或人工处置，工具不自动写入。"))
            continue
        produced = run_fixer(function, fix, check_id, result)
        if produced is None:
            continue
        for action in (produced if isinstance(produced, list) else [produced]):
            if action.kind not in allowed and action.kind != "manual":
                action.note = (action.note + f" 当前 {fix.mode} 模式不执行 {action.kind}；使用 --mode standard 或更高。").strip()
                action.kind = "deferred"
            actions.append(action)
    actions = prepare(fix, actions)
    order = {"create": 0, "append": 1, "patch": 2, "deferred": 3, "manual": 4}
    return sorted(actions, key=lambda item: (order.get(item.kind, 9), item.check_id))


def prepare(fix: FixContext, actions: list[FixAction]) -> list[FixAction]:
    """各 fixer 的产出到可写计划：先拦 drift，再合并同文件写入，最后记下计划时内容。

    plan 与 fix 的刷新阶段共用这一条管线；漏掉 drift 一步，刷新阶段就会把人工修改洗掉。
    """
    return finalize(fix, _merge_patch_actions(fix, _merge_anchor_actions(fix, guard_drift(fix, actions))))


def refresh(fix: FixContext, only: set[str] | None = None, snapshot: bool = False) -> list[FixAction]:
    """apply 之后重算派生内容（锚点段落、目录树、说明页、待办），返回经 prepare 的动作。

    与 plan 同一套门槛：只刷新本模式评估到、且不是不适用/已豁免/未开启的检查。
    刷新阶段曾无条件调用全部刷新 fixer，fast 于是写出 L1 的 .gitignore、仓库红线锚点，
    以及没加 --startup 的快速启动段，而 fast 的计划里根本看不到这些写入。

    待办汇总的是其余检查的结论，必须等其余派生内容写完、结论复核后才能生成：
    snapshot=False 刷新除待办以外的全部派生内容（含 AGENTS.md 里指向待办的稳定段落），
    snapshot=True 只生成待办本身。fixer 产出的 manual 不在这里返回——第一轮计划已报过。
    """
    allowed = MODE_ALLOWED_KINDS[fix.mode]
    produced: list[FixAction] = []
    for check_id, result in fix.results.items():
        if check_id not in REFRESH_FIXERS or (only and check_id not in only) or inactive(result):
            continue
        if check_id == "CHK-NAV-004":
            function = _fix_todo if snapshot else _fix_status_pointer
        elif snapshot:
            continue
        else:
            function = FIXERS[check_id]
        generated = run_fixer(function, fix, check_id, result)
        produced.extend(generated if isinstance(generated, list) else ([generated] if generated else []))
    return prepare(fix, [item for item in produced if item.kind in allowed])


def guard_drift(fix: FixContext, actions: list[FixAction]) -> list[FixAction]:
    """写入前比对锚点摘要：锚点内有人工修改时不覆盖该锚点，转为人工处置。

    借鉴 ant apply：上次写入的指纹与当前状态对不上就是带外修改，默认拒绝，显式 --force 才覆盖。
    粒度是锚点而不是文件——只把被人改过的那一段换回原文，同一文件其他锚点照常更新。
    没有摘要的旧格式锚点不报 drift（没有信号好过错误信号），本次写入顺带补上摘要。
    """
    result: list[FixAction] = []
    for action in actions:
        path = fix.repo / action.path
        if action.kind != "append" or action.content is None or not path.is_file():
            result.append(action)
            continue
        existing = read_text(path)
        drifted = anchors.drifts(existing, action.content)
        if not drifted:
            result.append(action)
            continue
        if fix.force:
            names = "、".join(item.anchor for item in drifted)
            action.note = (action.note + f" 已按 --force 以生成内容覆盖锚点 {names} 内的人工修改。").strip()
            result.append(action)
            continue
        result.extend(_drift_action(action, item) for item in drifted)
        kept = anchors.restore(action.content, existing, drifted)
        if kept != existing:
            action.content, action.diff = kept, make_diff(fix.repo, action.path, kept)
            result.append(action)
    return result


def _drift_action(action: FixAction, drift: anchors.Drift) -> FixAction:
    # 锚点 ID 多数就是检查 ID；REPO-TREE、TODO 这类派生锚点归到产生它的检查。
    check_id = drift.anchor if drift.anchor in action.check_id.split("+") else action.check_id
    return FixAction(
        check_id, "manual", action.path,
        f"{action.path} 的 agent-ready 锚点 {drift.anchor} 自上次 fix 后被人工修改，拒绝覆盖", "none", None, "",
        f"{action.path} 中锚点 {drift.anchor} 的正文与上次 fix 记录的摘要不一致"
        f"（记录 sha256:{drift.recorded}，当前 sha256:{drift.current}），说明锚点内有人工修改；"
        "本次不写该锚点，同一文件的其他锚点照常更新。处置二选一：把要保留的内容移到锚点外后重跑 fix；"
        "或确认放弃这些修改，用 fix --force 以生成内容覆盖。",
        drift=drift)


def finalize(fix: FixContext, actions: list[FixAction]) -> list[FixAction]:
    """为改写动作记下计划时的内容；无法逐字节还原的已有文件（非 UTF-8、混用换行）降级为人工处置。

    在计划阶段就降级，而不是留给写入预检：预检失败会让整批写入作废，一个人工文件的编码问题
    不该拦住其余文件的补全。
    """
    for action in actions:
        if action.kind in {"append", "patch"}:
            path = fix.repo / action.path
            problem = safe_io.encoding_problem(path.read_bytes(), action.path) if path.is_file() else None
            if problem:
                # read_text 对非 UTF-8 返回空串，算出的 diff 是整页新内容，留着只会误导。
                action.kind, action.content, action.diff = "manual", None, ""
                action.note = (action.note + f" {problem}；工具不改写该文件。").strip()
                continue
            action.expected = read_text(path)
    return actions


def run_fixer(function: Callable[[FixContext], FixAction | list[FixAction] | None], fix: FixContext,
              check_id: str, result: dict[str, Any]) -> FixAction | list[FixAction] | None:
    """锚点残缺时把写入降级为人工处置，不让一个文件的问题中止整次修复。"""
    try:
        return function(fix)
    except AnchorError as error:
        return FixAction(check_id, "manual", (result.get("paths") or ["-"])[0], str(error), "none", None, "",
                         "锚点需人工修复，工具不改写该文件。")


def _merge_anchor_actions(fix: FixContext, actions: list[FixAction]) -> list[FixAction]:
    """把落在同一文件上的多个锚点写入折叠成一个动作。

    每个 fixer 的 content 都是基于**原始**文件内容算的；直接依次写入会让后者
    覆盖前者，静默丢掉已经算好的段落。这里按顺序重放锚点，得到唯一的最终内容。
    """
    grouped: dict[str, list[FixAction]] = {}
    for action in actions:
        if action.anchor and action.kind in {"create", "append"}:
            grouped.setdefault(action.path, []).append(action)
    merged: list[FixAction] = []
    folded: set[int] = set()
    for path, group in grouped.items():
        if len(group) < 2:
            continue
        content = read_text(fix.repo / path)
        for action in group:
            check_id, body, comment = action.anchor        # type: ignore[misc]
            content = upsert_anchor(content, check_id, body, comment)
        head = group[0]
        merged.append(FixAction(
            "+".join(action.check_id for action in group), head.kind, path,
            "；".join(action.reason for action in group), "low", content,
            make_diff(fix.repo, path, content),
            f"合并 {len(group)} 个锚点段落一次写入，避免互相覆盖",
        ))
        folded.update(id(action) for action in group)
    return [action for action in actions if id(action) not in folded] + merged


WRITE_KINDS = {"create", "append", "patch"}


class WriteError(RuntimeError):
    """写入被预检拒绝（stage=precheck，一个字节都没写）或中途失败（stage=write）。

    failures 逐条给出路径与原因；中途失败时已落盘的动作保持 applied=True，调用方据此照常出报告。
    """

    def __init__(self, stage: str, failures: list[dict[str, str]]) -> None:
        self.stage, self.failures = stage, failures
        super().__init__("；".join(f"{item['path']}：{item['reason']}" for item in failures))


def _failure(stage: str, action: FixAction, reason: str) -> dict[str, str]:
    return {"stage": stage, "check_id": action.check_id, "kind": action.kind, "path": action.path, "reason": reason}


def _expected(repo: Path, action: FixAction) -> str:
    return action.expected if action.expected is not None else read_text(repo / action.path)


def precheck(repo: Path, actions: list[FixAction]) -> list[dict[str, str]]:
    """任何写入之前校验全部前置条件，返回全部不满足项；规则复用 safe_io，不另抄一份。

    按动作顺序模拟：同一批里先写后改同一文件时，后者的 expected 对照的是前者写入后的内容，
    否则预检放行、真正写到第二个才失败，又回到"写了一半"。
    """
    failures: list[dict[str, str]] = []
    planned: dict[str, str] = {}
    for action in actions:
        if action.kind not in WRITE_KINDS or action.content is None:
            continue
        if action.kind == "create":
            reason = ("同一批写入重复创建该文件" if action.path in planned
                      else safe_io.create_problem(repo, action.path))
        else:
            reason = safe_io.replace_problem(repo, action.path, _expected(repo, action), planned.get(action.path))
        if reason:
            failures.append(_failure("precheck", action, reason))
        planned[action.path] = action.content
    return failures


def apply(repo: Path, actions: list[FixAction]) -> list[FixAction]:
    """预检全部通过才开始写；写入中途失败（竞态、I/O）停在第一处，抛 WriteError。"""
    failures = precheck(repo, actions)
    if failures:
        raise WriteError("precheck", failures)
    try:
        _write_all(repo, actions)
    finally:
        # 新建文件或改 .gitignore 会改变文件清单；写到一半失败也可能已落盘，一律丢弃缓存。
        commands_detect.invalidate_repo_files()
    return actions


def _write_all(repo: Path, actions: list[FixAction]) -> None:
    for action in actions:
        if action.kind not in WRITE_KINDS or action.content is None:
            continue
        destination = repo / action.path
        try:
            if action.kind == "create":
                safe_io.create(repo, action.path, action.content)
            else:
                safe_io.replace(repo, action.path, action.content, _expected(repo, action))
        except FileExistsError as error:
            raise WriteError("write", [_failure("write", action, f"目标在预检后被创建，create 不覆盖：{action.path}")]) from error
        except (OSError, ValueError) as error:
            raise WriteError("write", [_failure("write", action, str(error) or type(error).__name__)]) from error
        action.applied = True                          # 已落盘：后续步骤失败也必须出现在报告里
        if action.path.startswith("scripts/"):
            try:
                destination.chmod(destination.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError as error:
                raise WriteError("write", [_failure("write", action, f"已写入但无法设为可执行：{error}")]) from error


# --- 工程目录结构、目录树说明与 Samples --------------------------------------

#: 目录名 -> (ID 前缀, 职责, 最低模式, 对应的 sources 类别)
#: 带 sources 类别的行只是"说明哪类对象放哪儿"，真实位置一律由 Manifest 的 sources 决定；
#: 这里的目录名只是"哪类对象放哪儿"的说明，真实位置一律由 Manifest 的 sources 决定。
ENGINEERING_LAYOUT = {
    "waivers": ("WVR-*", "规则例外：批准人、补偿措施、到期时间、后续修复项", "standard", "waivers"),
    "deliveries": ("DLV-*", "某条 Requirement 的实现、验证、发布三个独立维度", "deep", "deliveries"),
    "evidence": ("EVD-*", "绑定版本的验证记录；产物放同目录的 artifacts/", "deep", "evidence"),
}


#: 六类对象的阅读顺序：人先写 Requirement，再有 Policy/ADR，然后才有交付与证据。
OBJECT_ORDER = ("requirements", "policies", "adrs", "deliveries", "evidence", "waivers")


def object_catalog() -> list[tuple[str, str, str]]:
    """(sources 类别, ID 前缀, 职责)，覆盖全部六类。

    职责文案分散在 DOCS_OBJECT_LAYOUT 和 ENGINEERING_LAYOUT 两张表里（按谁写得多分组），
    但目录说明要一次列全，所以在这里合并，不在各处各抄一份。
    """
    catalog = {kind: (prefix, responsibility)
               for _d, (prefix, responsibility, kind) in DOCS_OBJECT_LAYOUT.items()}
    catalog.update({kind: (prefix, responsibility)
                    for _d, (prefix, responsibility, _tier, kind) in ENGINEERING_LAYOUT.items() if kind})
    return [(kind, *catalog[kind]) for kind in OBJECT_ORDER]


def active_catalog(fix: FixContext) -> list[tuple[str, str, str]]:
    catalog = object_catalog()
    if live_verification(fix):
        return [row for row in catalog if row[0] != "evidence"]
    return catalog


def alternative_object_models(fix: FixContext) -> dict[str, dict]:
    """Manifest 中明确且完整的替代对象模型；只影响 fixer 的原生脚手架。"""
    return object_store.active_alternative_object_models(getattr(fix.ctx, "manifest", None) or {})


def object_destination(fix: FixContext, kind: str) -> str:
    """供派生文档展示的对象去向；不把替代 provider 伪装成原生目录。"""
    model = alternative_object_models(fix).get(kind)
    if model:
        keys = "、".join(f"`sources.{key}`" for key in model["source_keys"])
        return f"替代模型 `{model['provider']}`（{keys}）"
    return f"`{resolved_object_locations(fix)[kind]}/`"


def alternative_models_section(fix: FixContext) -> list[str]:
    models = alternative_object_models(fix)
    if not models:
        return []
    labels = {kind: (prefix, responsibility) for kind, prefix, responsibility in object_catalog()}
    rows = []
    for kind in OBJECT_ORDER:
        if kind not in models:
            continue
        prefix, responsibility = labels[kind]
        rows.append(f"| `{kind}` | {prefix} | {responsibility} | {object_destination(fix, kind)} |")
    return [
        "## 替代对象模型",
        "",
        "以下类型由 Manifest 显式声明的替代模型承载。`fix` 不为它们创建原生目录或 `samples/`；",
        "该声明只避免第二套事实源，未注册语义 adapter 前不进入原生对象图，也不计为 L2 通过。",
        "",
        "| 原生类型 | ID 前缀 | 语义 | 实际来源 |",
        "|---|---|---|---|",
        *rows,
        "",
    ]


def layout_entry(name: str) -> str:
    """目录加尾部斜杠，文件不加——说明文档里把文件写成目录同样是画不存在的路径。"""
    return name if Path(name).suffix else f"{name}/"
#: 人手写的对象：markdown + frontmatter，放 docs/ 下，写起来和普通文档一样。
DOCS_OBJECT_LAYOUT = {
    "requirements": ("REQ-*", "预期行为、验收条件、非目标和约束", "requirements"),
    "policies": ("POL-*", "规则：级别、范围、执行方式", "policies"),
    "decisions": ("ADR-*", "架构决策：背景、选择、替代方案、后果", "adrs"),
}
DOCS_LAYOUT = {}
MODE_RANK = {"fast": 0, "standard": 1, "deep": 2}


def tier_allowed(tier: str, mode: str) -> bool:
    return MODE_RANK[tier] <= MODE_RANK[mode]


def resolve_engineering_root(fix: FixContext) -> tuple[str, str]:
    """engineering/ 被别的用途占用时换名，避免把工程对象混进源码包。"""
    default = fix.repo / "engineering"
    if commands_detect.is_directory_occupied(default):
        record_conflict(fix, {"preferred": "engineering", "chosen": ".agent-friendly",
                              "reason": "engineering/ 已含源码，不能混放工程对象"})
        return ".agent-friendly", "`engineering/` 已被源码占用，工程对象改放 `.agent-friendly/`。"
    return "engineering", ""


def object_sources(fix: FixContext, root: str) -> dict[str, str]:
    """既有对象目录优先映射，其余落到 commands_detect 的默认布局。

    `root` 只影响 engineering/ 自身的落点（manifest、README、TODO），
    对象目录不跟着它走：默认布局里 Delivery/Evidence 在 `specs/`、Waiver 在 `policies/`，
    engineering/ 被源码占用时它们本来就不受影响。
    """
    del root                                           # 保留参数是为了调用点语义清晰
    return commands_detect.resolve_object_sources(fix.repo)


def resolved_object_locations(fix: FixContext) -> dict[str, str]:
    """对象类别 -> 实际目录。派生文档一律从这里取位置，不再各写一份硬编码路径。

    优先读 Manifest 已声明的 `sources`（`init` 先写 Manifest 再补全，读它才不会自相矛盾），
    Manifest 缺失时退回按仓库探测的结果。
    """
    declared = (getattr(fix.ctx, "manifest", None) or {}).get("sources") or {}
    resolved = commands_detect.resolve_object_sources(fix.repo)
    locations: dict[str, str] = {}
    for kind, fallback in resolved.items():
        patterns = declared.get(kind) or []
        pattern = patterns[0] if isinstance(patterns, list) and patterns else fallback
        locations[kind] = commands_detect.object_directory(str(pattern))
    return locations
SKIP_TREE_ENTRIES = {
    ".git", ".idea", ".vscode", "node_modules", "vendor", "target", "dist",
    "build", "output", "__pycache__", ".venv", ".codegraph", ".DS_Store",
}


def _module_notes(fix: FixContext) -> dict[str, str]:
    """已声明模块的路径 -> 职责，用于目录树里标注既有目录。"""
    notes: dict[str, str] = {}
    for module in (fix.ctx.manifest or {}).get("modules", []) or []:
        if isinstance(module, dict) and module.get("path"):
            top = str(module["path"]).strip("/").split("/")[0]
            responsibility = str(module.get("responsibility", ""))
            notes.setdefault(top, "模块" if PLACEHOLDER in responsibility else responsibility)
    return notes


def human_object_rows(fix: FixContext, parent: str) -> list[tuple[str, str, str]]:
    """`parent/` 下实际住着的人写对象：(子目录, ID 前缀, 说明)。

    位置以 Manifest 的 `sources` 为准。仓库把 Requirement/Policy/ADR 映射到别处时
    这里就不返回它们——不能在目录说明里画一套 Manifest 里没有的目录，
    那会变成和 Manifest 并存的第二套事实。
    """
    declared = (getattr(fix.ctx, "manifest", None) or {}).get("sources") or {}
    resolved = commands_detect.resolve_object_sources(fix.repo)
    locations = resolved_object_locations(fix)
    alternative = alternative_object_models(fix)
    rows = []
    for kind, prefix, responsibility in active_catalog(fix):
        if kind in alternative:
            continue
        location = locations[kind]
        if not location.startswith(f"{parent}/"):
            continue
        patterns = declared.get(kind) or []
        pattern = str(patterns[0]) if isinstance(patterns, list) and patterns else resolved[kind]
        # 老仓库的对象可能还是 YAML，别一律标成 markdown。
        fmt = "markdown + frontmatter" if pattern.endswith(".md") else "YAML"
        rows.append((location.split("/", 1)[1], prefix, f"{responsibility}（{fmt}）"))
    return rows


def object_parents(fix: FixContext) -> dict[str, str]:
    """对象目录的顶层父目录 -> 一句话说明。目录树要把它们展开，不能只写「既有目录」。"""
    parents: dict[str, str] = {}
    alternative = alternative_object_models(fix)
    for kind, _prefix, _responsibility in active_catalog(fix):
        if kind in alternative:
            continue
        top = resolved_object_locations(fix)[kind].split("/", 1)[0]
        parents.setdefault(top, "受 Schema 约束的工程对象（见下）")
    return parents


def repo_tree(fix: FixContext) -> str:
    """基于仓库真实内容生成目录树。

    目录树在 plan 阶段生成，此时本次将要创建的目录还不在磁盘上，
    因此必须把它们显式并入，否则说明文档会漏掉它自己所在的目录。
    """
    notes = _module_notes(fix)
    owner_source = ownership_source(fix)
    known = {
        "AGENTS.md": "Agent 短入口：导航、标准命令、操作边界",
        "README.md": "人类入口",
        "REVIEW.md": "评审 Agent 的评审指令：什么算 Important、哪些不要报告",
        "Makefile": "标准命令聚合入口",
        "docs": ("需求、规则、决策（markdown）与散文文档"
                 if human_object_rows(fix, "docs") else "散文文档：架构说明与运行手册"),
        "engineering": "仓库入口清单、接入待办与对象布局说明（见下）",
        ".github": "CI 工作流与 PR 契约模板",
        ".gitlab": "MR 契约模板",
        ".gitlab-ci.yml": "CI 流水线：复用本地 make verify",
        ".codebase": "Codebase 流水线（门禁以 pipelines/ 为准）与评审配置",
    }
    if owner_source:
        known.setdefault(Path(owner_source).parts[0], "归属规则")
    for parent, label in object_parents(fix).items():
        known.setdefault(parent, label)
    guaranteed = {"AGENTS.md": False, "README.md": False, "engineering": True, "docs": True}
    guaranteed.update({parent: True for parent in object_parents(fix)})
    entries: dict[str, tuple[bool, str]] = {}
    # 只列仓库自身的条目：被忽略的产物（coverage.xml、.venv、临时日志）不进目录说明。
    own = {Path(name).parts[0] for name in commands_detect.repo_files(fix.repo)}
    for path in fix.repo.iterdir():
        if path.name not in own and path.name not in guaranteed:
            continue
        # 点号开头的默认隐藏，但 .github 承载 CI 入口，属于"看懂仓库"必须看到的部分。
        if path.name in SKIP_TREE_ENTRIES or (path.name.startswith(".") and path.name not in
                                              {".gitignore", ".github", ".gitlab", ".gitlab-ci.yml", ".codebase"}):
            continue
        label = known.get(path.name) or notes.get(path.name) or ("既有目录" if path.is_dir() else "")
        entries[path.name] = (path.is_dir(), label)
    for name, is_dir in guaranteed.items():
        entries.setdefault(name, (is_dir, known.get(name, "")))

    ordered = sorted(entries.items(), key=lambda item: (not item[1][0], item[0].lower()))
    rendered = [(name + ("/" if is_dir else ""), label) for name, (is_dir, label) in ordered]
    width = max((len(name) for name, _ in rendered), default=20)

    lines = [f"{fix.repo.name}/"]
    for index, (name, label) in enumerate(rendered):
        last = index == len(rendered) - 1
        lines.append(f"{'└── ' if last else '├── '}{name:<{width}}  {label}".rstrip())
        bare = name.rstrip("/")
        if bare not in ({"engineering", "docs", fix_root(fix)} | set(object_parents(fix))):
            continue
        stem = "    " if last else "│   "
        if bare == "docs":
            sub = [(directory + "/", prefix, responsibility)
                   for directory, prefix, responsibility in human_object_rows(fix, "docs")]
            sub += [("architecture/", "", "系统结构说明；模块地图由 fix 派生"),
                    ("runbooks/", "", "运行、排障、恢复流程")]
        elif bare != fix_root(fix):
            sub = [(directory + "/", prefix, responsibility)
                   for directory, prefix, responsibility in human_object_rows(fix, bare)]
        else:
            sub = [("manifest.yaml", "", "仓库入口清单：模块、Owner、命令、检查范围"),
                   ("TODO.md", "", "接入待办清单（由 fix 生成）")]
            locations = resolved_object_locations(fix)
            alternative = alternative_object_models(fix)
            for directory, (prefix, responsibility, tier, kind) in ENGINEERING_LAYOUT.items():
                # 对象目录由 sources 决定，落在 engineering/ 之外时不要挂在这棵子树下——
                # 挂上去等于在目录树里凭空画一个永远不会出现的目录。位置见根 README 的表。
                if kind == "evidence" and live_verification(fix):
                    continue
                if kind and (kind in alternative or not locations[kind].startswith(f"{fix_root(fix)}/")):
                    continue
                if kind and kind in commands_detect.detect_object_roots(fix.repo):
                    note = responsibility.replace("**", "")          # 已经有对象了，不是"待创建"
                elif not tier_allowed(tier, fix.mode):
                    note = f"{responsibility.replace('**', '')}（{tier} 模式创建）"
                else:
                    note = responsibility.replace("**", "")
                sub.append((layout_entry(directory), prefix, note))
            sub += [(directory + "/", prefix, responsibility)
                    for directory, prefix, responsibility in human_object_rows(fix, fix_root(fix))]
        if not sub:
            continue
        inner_width = max(len(item[0]) for item in sub)
        for position, (child, prefix, responsibility) in enumerate(sub):
            edge = "└──" if position == len(sub) - 1 else "├──"
            marker = f"{prefix}  " if prefix else ""
            lines.append(f"{stem}{edge} {child:<{inner_width}}  {marker}{responsibility}".rstrip())
    return "\n".join(lines)


#: 旧版整页生成时的归属说明；只用于识别“从未被人改过”的旧文件，以便安全迁移到锚点托管。
LEGACY_DOCS_OWNERSHIP = "本文件整份由 `fix` 生成。工程对象全部由人维护，工具只校验和汇总。"
DOCS_OWNERSHIP = ("本文件 `agent-ready` 锚点内由 `fix` 生成，锚点外由人维护；锚点内的人工修改会被 `fix` 发现并拒绝覆盖，"
                  "需移到锚点外，或用 `fix --force` 以生成内容覆盖。工程对象全部由人维护，工具只校验和汇总。")


def derived_page(fix: FixContext, relative: str, anchor: str, body: str, legacy: tuple[str, ...] = ()) -> str | None:
    """派生说明页应有的完整内容：锚点内重算，锚点外归人。

    返回 None 表示文件没有工具锚点、内容也不等于任何一版生成结果——里面可能有人写的内容，
    不能托管，更不能覆盖。旧版整页生成且从未被改过的文件（等于 body 或 legacy 之一）才迁移。
    """
    existing = read_text(fix.repo / relative)
    prefix = GENERATED_NOTICE + "\n"
    if relative == "docs/architecture/README.md":
        repository_id = re.sub(r"[^a-z0-9._-]+", "-", fix.repo.name.lower()).strip("._-") or "repository"
        prefix = "\n".join([
            "---",
            f"id: {repository_id}.architecture",
            "title: 架构与文档导航",
            "summary: 提供仓库架构、工程对象和文档目录的统一导航。",
            "type: architecture",
            "tags: [architecture, documentation, navigation]",
            "related_repos: []",
            "status: active",
            f'updated: "{date.today().isoformat()}"',
            "---",
            "",
            "# 架构与文档导航",
            "",
            GENERATED_NOTICE,
            "",
        ])
    fresh = prefix + upsert_anchor("", anchor, body)
    if not existing:
        return fresh
    if anchors.has_begin(existing, anchor):
        return upsert_anchor(existing, anchor, body)
    if existing.strip() in {body.strip(), *(item.strip() for item in legacy)}:
        return fresh
    return None


def derived_pages(fix: FixContext) -> list[tuple[str, str, str, tuple[str, ...]]]:
    """(路径, 锚点, 应生成的正文, 旧版整页正文)。扫描与 fix 共用同一份定义，避免判定分叉。"""
    root = fix_root(fix)
    docs = docs_overview(fix)
    return [(f"{root}/README.md", "ENG-OVERVIEW", engineering_overview(fix), ()),
            ("docs/architecture/README.md", "DOCS-OVERVIEW", docs,
             (docs.replace(DOCS_OWNERSHIP, LEGACY_DOCS_OWNERSHIP),))]


def docs_overview(fix: FixContext) -> str:
    """docs/ 的边界说明。

    工程对象改成 markdown 之后，docs/ 里同时住着**受校验的对象**和**普通散文**。
    界线因此从「目录」下沉到「子目录 + frontmatter」——这份说明是唯一能讲清楚的地方。
    """
    root = fix_root(fix)
    contracts = commands_detect.detect_contracts(fix.repo)
    contract_line = ("、".join(f"`{item}`" for item in contracts) if contracts
                     else "（本仓库暂未识别出接口契约文件）")
    alternative = alternative_object_models(fix)
    rows = human_object_rows(fix, "docs")
    if rows:
        objects_section = [
            "## 受校验的工程对象",
            "",
            "以下子目录里的 `.md` **必须以 `---` 包裹的 frontmatter 开头**，声明稳定 ID、Owner 和状态。",
            "它们会进入对象图、被检查器校验、被 Evidence 和 Delivery 按 ID 引用。",
            "",
            "| 子目录 | ID 前缀 | 内容 |",
            "|---|---|---|",
            *[f"| `{directory}/` | {prefix} | {responsibility} |" for directory, prefix, responsibility in rows],
            "",
            "写法：frontmatter 只放机器必须读的短字段，正文用约定标题写散文。",
            "验收条件用 `### AC-01 描述` 的形式，Evidence 以 `REQ-XXX-001#AC-01` 引用。",
            "原生对象照着各目录 `samples/` 里的示例写，或用对应的 `agent-friendly-repo new` 命令生成骨架。",
            "",
            "**没有 frontmatter 的 `.md` 放进这些目录会被检查器直接报错**——这是正式对象和",
            "随手写的说明之间唯一的区分方式，不要绕过它。",
            "",
        ]
        intro = "这个目录里有两类内容，**判断方式是看有没有 frontmatter**："
    else:
        # 本仓库把对象映射到了 docs/ 之外，这里就只剩散文，别再画一套不存在的目录。
        destinations = "、".join(
            f"{label} 在 {object_destination(fix, kind)}"
            for kind, label in (("requirements", "Requirement"), ("policies", "Policy"), ("adrs", "ADR"))
        )
        objects_section = [
            "## 这里没有受校验的工程对象",
            "",
            f"本仓库的 {destinations}，由 `{root}/manifest.yaml` 决定。",
            "新增原生对象使用对应的 `agent-friendly-repo new` 命令；替代类型遵循 provider 自身契约。**不要**在 `docs/` 下",
            "另建一套 `requirements/`、`policies/`、`decisions/`，那会变成和 Manifest 并存的第二套事实。",
            "",
        ]
        intro = "这个目录放**散文**：受 Schema 约束的对象不在这里。"
    alternative_section = alternative_models_section(fix)
    requirement_destination = object_destination(fix, "requirements")
    delivery_destination = object_destination(fix, "deliveries")
    evidence_destination = object_destination(fix, "evidence")
    waiver_destination = object_destination(fix, "waivers")
    evidence_note = ("替代 Evidence 按 provider 契约生成；其存在本身不等于原生 Evidence 有效。"
                     if "evidence" in alternative else
                     "原生 Evidence **完全由 `record-evidence` 生成**，不要手写。")
    return "\n".join([
        "# 文档",
        "",
        intro,
        "",
        *objects_section,
        *alternative_section,
        "## 普通散文",
        "",
        "| 子目录 | 内容 |",
        "|---|---|",
        "| `architecture/` | 系统怎么组织：模块、边界、依赖。模块地图由 `fix` 从 Manifest 派生 |",
        "| `runbooks/` | 怎么运行、排障、恢复。内容只能人写 |",
        "",
        "不需要 frontmatter，不进对象图，不被机器校验。",
        "",
        "## 不要新建的目录",
        "",
        "| 想建的目录 | 为什么不 | 应该去哪 |",
        "|---|---|---|",
        f"| `api/` | API 的权威来源是契约文件：{contract_line}。手写一份会变成第二套事实并漂移 | "
        "要人读版就**从契约生成**；生成物不是源文档，不手工编辑 |",
        "| `docs/features/`、`docs/specs/` | 写了预期行为和验收条件的「功能说明」**就是 Requirement** | "
        f"{requirement_destination}；原生对象须带 frontmatter 和稳定 ID，替代类型按 provider 契约 |",
        "",
        "## 不在这里的",
        "",
        f"Delivery 在 {delivery_destination}，Waiver 在 {waiver_destination}。",
        ("即时验证以本次必需命令结果为准，无需提交索引或日志。" if live_verification(fix)
         else f"Evidence 在 {evidence_destination}。{evidence_note}"),
        f"布局与 ID 规则见 [`{root}/README.md`](../{root}/README.md)。",
        "",
        "## 谁维护",
        "",
        "`architecture/overview.md` 的 `agent-ready` 锚点段由 `fix` 从 Manifest 重算，锚点外由人维护。",
        DOCS_OWNERSHIP,
    ])


def repo_structure_body(fix: FixContext) -> str:
    """整仓目录结构。放在根 README，因为那是人和 Agent 第一个打开的文件。"""
    root = fix_root(fix)
    # 对象目录由 sources 决定，可能散在 docs/、specs/、policies/，逐个列出才不会误导。
    alternative = alternative_object_models(fix)
    object_dirs = "`、`".join(sorted({f"{path}/" for kind, path in resolved_object_locations(fix).items()
                                      if kind not in alternative and not (kind == "evidence" and live_verification(fix))}))
    native_object_row = ([f"| `{object_dirs}` | 受 Schema 约束的原生工程对象；位置由 "
                          f"`{root}/manifest.yaml` 的 `sources` 决定 | 见该目录说明 |"]
                         if object_dirs else [])
    alternative_row = []
    if alternative:
        providers = "、".join(sorted({f"`{model['provider']}`" for model in alternative.values()}))
        alternative_row = [
            f"| Manifest `object_models` | 替代对象模型 {providers}；不生成原生 samples，未接 adapter 不计入 L2 | provider 契约维护 |"
        ]
    owner_source = ownership_source(fix)
    owner_row = ([f"| `{owner_source}` | 归属规则，按模块划分。机器解析，不能改成表格 | 人维护 |"]
                 if owner_source else [])
    return "\n".join([
        "## 目录结构",
        "",
        "```text",
        repo_tree(fix),
        "```",
        "",
        "| 位置 | 放什么 | 谁维护 |",
        "|---|---|---|",
        "| `AGENTS.md` | Agent 短入口：标准命令、操作边界、接入状态指引 | 工具生成锚点段，锚点外由人维护 |",
        f"| `{root}/` | 仓库入口清单与工程对象的布局说明，见 [`{root}/README.md`]({root}/README.md) | 见该目录说明 |",
        *native_object_row,
        *alternative_row,
        "| `docs/` | 散文：架构说明、运行手册。受 Schema 约束的对象另见上一行 | 人维护 |",
        *owner_row,
        "| `Makefile` | 标准命令唯一入口，本地和 CI 复用同一条路径 | 人维护 |",
        "",
        f"改动前先读 [`{root}/README.md`]({root}/README.md) 的「什么时候需要往这里加内容」——",
        "**大多数日常改动不需要新增工程对象**。",
    ])


def engineering_overview(fix: FixContext) -> str:
    root = fix_root(fix)
    mapped = commands_detect.detect_object_roots(fix.repo)
    locations = resolved_object_locations(fix)
    alternative = alternative_object_models(fix)
    # 启用的对象一张表。位置以 Manifest 的 sources 为准，别在这里再写一套路径。
    entries = []
    for kind, prefix, responsibility in active_catalog(fix):
        if kind in alternative:
            entries.append(
                f"| {object_destination(fix, kind)} | {prefix} | {responsibility} | "
                "不建原生 samples；未接 adapter 不计入 L2 |")
            continue
        state = ("映射既有目录" if kind in mapped else "已建，示例见 `samples/`"
                 if (fix.repo / locations[kind] / "samples").is_dir() else "按需出现；standard 及以上的 fix 会放示例")
        entries.append(f"| `{locations[kind]}/` | {prefix} | {responsibility} | {state} |")
    rows = "\n".join(entries)
    alternative_section = alternative_models_section(fix)
    maintenance_rows = [
        f"| `{root}/README.md`、原生对象目录的 `samples/`、`docs/architecture/overview.md` | **工具派生** | "
        "agent-ready 锚点**内**重算，发现人工修改时拒绝覆盖；锚点**外**的内容保留 |",
        f"| `{root}/TODO.md` | 工具生成 | 每次重算；以 `>` 开头的认领和备注行保留 |",
    ]
    if "evidence" not in alternative and not live_verification(fix):
        maintenance_rows.append(
            f"| `{locations['evidence']}/`（含 `artifacts/`） | 工具生成（`record-evidence`） | "
            "不覆盖；重新验证会产生新的 Evidence，旧的保留为历史 |")
    if "deliveries" not in alternative:
        maintenance_rows.append(
            f"| `{root}/manifest.yaml`、`{locations['deliveries']}/` | **人机混合** | "
            "只补缺失字段。`commands`、`implementation.revision`、`verification.evidence` 由工具维护；"
            "职责、边界、Owner、scope 由人写 |")
    human_native = [kind for kind in ("requirements", "policies", "waivers", "adrs") if kind not in alternative]
    if human_native:
        human_paths = "、".join(f"`{locations[kind]}/`" for kind in human_native)
        maintenance_rows.append(
            f"| {human_paths}、`{root}/open-items.yaml` | **人写** | 工具只校验和汇总，从不改写内容 |")
    by_provider: dict[str, set[str]] = {}
    for model in alternative.values():
        by_provider.setdefault(model["provider"], set()).update(model["source_keys"])
    for provider, keys in sorted(by_provider.items()):
        sources = "、".join(f"`sources.{key}`" for key in sorted(keys))
        maintenance_rows.append(
            f"| 替代模型 `{provider}`（{sources}） | provider 契约维护 | `fix` 不写入，不把声明本身视为 L2 通过 |")

    def writer(kind: str, native: str) -> str:
        model = alternative.get(kind)
        return (f"`{model['provider']}` provider 工作流；仍须 Human 承担对应批准责任" if model else native)

    evidence_trigger = ("按替代 provider 契约执行验证并生成记录" if "evidence" in alternative else
                        "**跑验证时自动生成**，不要手写")
    return "\n".join([
        "# 工程事实目录",
        "",
        "本目录是这个仓库**机器可解析工程对象**的入口：入口清单、接入待办和布局说明放这里，",
        "对象本身放哪儿由 `manifest.yaml` 的 `sources` 决定，见下表。Human 和 Agent 使用同一套对象。",
        "",
        f"整仓目录结构见根目录 [`README.md`](../README.md) 的「目录结构」一节；",
        "本文只说明这个目录内部的规则。",
        "",
        "## 每个目录放什么",
        "",
        "| 位置 | ID 前缀 | 放什么 | 状态 |",
        "|---|---|---|---|",
        rows,
        "",
        *alternative_section,
        "## 什么时候需要往这里加内容",
        "",
        "**大多数日常改动不需要动这个目录。** 如果每次改代码都要加对象，这套东西会被绕过。",
        "",
        "不需要新增 Requirement 的情况：修 bug 且不改外部行为、重构、改实现细节、",
        "加日志监控、升依赖。这类改动只需在变更说明里写清「不改变外部行为」及依据。",
        "",
        "需要新增时：",
        "",
        "| 对象 | 触发时机 | 谁来写 |",
        "|---|---|---|",
        "| `REQ-*` | **改变外部可观察行为前**：新功能、改接口语义、改错误码、改默认值、改兼容性 | "
        f"{writer('requirements', '提出变更的人。Agent 可起草，但必须保持 `draft` 等 Owner 批准')} |",
        f"| `DLV-*` | 开始实现某条 Requirement 时 | {writer('deliveries', '实现者')} |",
        ("| 即时验证 | 交付前核对当前提交的必需检查，无需提交索引或日志 | `verify --run-commands` |"
         if live_verification(fix) else
         f"| `EVD-*` | {evidence_trigger} | {writer('evidence', '`record-evidence` 命令')} |"),
        f"| `POL-*` | 出现一条「以后都得这样」的规则时 | {writer('policies', '定规则的人，Owner 批准后才生效')} |",
        f"| `WVR-*` | 明知违反 Policy 但必须放行时 | {writer('waivers', '申请人起草，**有权限的 Human 批准**；Agent 不得批准')} |",
        f"| `ADR-*` | 做了难以逆转的技术选择时 | {writer('adrs', '决策者')} |",
        "| `open-items.yaml` | 发现工具修不了、需要跟踪到人和日期的遗留 | 任何人 |",
        "| `manifest.yaml` | 模块结构、命令或检查范围变了 | 改结构的人 |",
        "",
        "判断不了「算不算改变外部行为」时，看这次改动有没有碰接口契约、公开 API、",
        "错误码或配置默认值。碰了就按改变行为处理。",
        "",
        "## 谁写什么",
        "",
        "重跑 `fix` 之前先看这张表，它决定你的修改会不会被覆盖：",
        "",
        "| 文件 | 谁维护 | 重跑 fix 的行为 |",
        "|---|---|---|",
        *maintenance_rows,
        "",
        "两条规则：**带 `agent-ready` 锚点的段落归工具重算**——工具会发现锚点内的人工修改并拒绝覆盖，",
        "要保留就移到锚点外，确认放弃就用 `fix --force` 覆盖；**锚点之外的内容工具永远不碰**。",
        "",
        "## 不要放进 engineering/ 的东西",
        "",
        "- **受 Schema 约束的对象** → 放 `sources` 声明的位置（见上表），不要在这里再放一份。",
        "- **散文文档**（架构说明、runbook、教程）→ 放 `docs/`。",
        "- **示例和未填写的模板** → 原生对象放对应目录的 `samples/`；替代类型遵循 provider 契约。",
        "  `sources` 的 glob 不递归，所以那里的内容永远不会进入对象图。",
        "- **已有权威来源的事实**（接口契约、CODEOWNERS、CI 配置）→ 留在原处，",
        "  用 `manifest.yaml` 映射，不要复制过来形成第二套事实。",
        "- **生成物** → 由声明的生成流程维护，不手工编辑。",
        "",
        "## ID 与命名",
        "",
        "- 仓库内唯一，且**不可复用**：对象删除后 ID 不得再分配给别的对象。",
        "- Acceptance 用 `<Requirement ID>#<Acceptance ID>` 寻址，例如 `REQ-XXX-001#AC-01`。",
        "- 文件名以 ID 开头，便于 `grep` 和人工定位。",
        "- 上表中的目录**按需出现**：写第一个对象时直接建文件即可，",
        "  不预先创建空目录（git 不跟踪空目录，预建也留不下来）。",
        "",
        "## 写对象时的注意事项",
        "",
        f"- 无法从仓库事实确认的内容保持 `{PLACEHOLDER}`，不要猜测后当成结论。",
        "- Agent 可以起草，但不能自行批准；新建对象保持 `draft` / `proposed`。",
        "- 原生对象照着对应目录 `samples/` 里的示例写；替代类型遵循 provider 契约。samples 内容**不进对象图**。",
        "- `[TODO.md](TODO.md)` 由 `fix` 生成，记录接入待办；",
        "  `[open-items.yaml](open-items.yaml)` 由人维护，记录需要跟踪到人和日期的工程遗留。",
        "",
        "## 状态是三个独立维度",
        "",
        "Requirement 的 `status` 只表示**定义审批**（`draft → accepted → deprecated`），",
        "不表示做完了。实现、验证、发布记录在 Delivery 的三个独立字段里，任何一个都不能",
        "推断另一个。",
        "",
        "## 本地检查",
        "",
        "```bash",
        f"{' '.join(fix.ctx.effective_commands()['verify'].get('argv') or ['<未绑定 verify 命令>'])}",
        "```",
        "",
    ])


def sample_objects(locations: dict[str, str], *, live: bool = False) -> dict[str, tuple[str, str]]:
    """示例对象，按 sources 类别返回 (语言, 正文)。

    每份示例落在对应对象目录的 `samples/` 子目录里。`sources` 的 glob 不递归，
    所以 `docs/workitems/active/REQ-*.md` 匹配不到
    `docs/workitems/active/samples/REQ-SAMPLE-001.md`——
    示例就在你要写对象的地方，但永远不会被当成本仓库的事实。
    """
    requirement = {
        "schema_version": 1,
        "id": "REQ-SAMPLE-001",
        "title": "示例：下单接口对重复请求幂等",
        "owner": "<填写 Manifest 中已声明的 Owner>",
        "status": "draft",
        "behavior": "同一 idempotency_key 在 24 小时内重复提交下单请求时，只创建一笔订单，"
                    "后续请求返回首次创建的订单且不产生副作用。",
        "acceptance": [
            {"id": "AC-01", "description": "相同 idempotency_key 的第二次请求返回首次订单 ID，且不新增订单记录。"},
            {"id": "AC-02", "description": "不同 idempotency_key 的请求各自创建订单。"},
            {"id": "AC-03", "description": "idempotency_key 缺失时请求被拒绝，返回明确错误码。"},
        ],
        "non_goals": [
            "不覆盖跨服务的分布式事务一致性。",
            "不保证 24 小时窗口之外的幂等。",
        ],
        "constraints": ["接口契约正本见对应的 proto 或 OpenAPI 文件。"],
        "policies": ["POL-SAMPLE-001"],
    }
    delivery = {
        "schema_version": 1,
        "id": "DLV-SAMPLE-001",
        "requirement": "REQ-SAMPLE-001",
        "owner": "<填写 Manifest 中已声明的 Owner>",
        "current": True,
        "change": {
            "reference": "PR:<填写 PR 或 MR 链接>",
            "scope": ["下单接口的幂等键校验与冲突处理"],
            "non_goals": ["不修改订单状态机"],
        },
        "implementation": {
            "status": "implemented",
            "revision": "" if live else "sha256:<由检查器计算，填错会被报为 stale>",
            "references": ["<实现文件路径>", "<测试文件路径>"],
        },
        "verification": {"evidence": [] if live else ["EVD-SAMPLE-001"], "not_applicable": False, "reason": ""},
        "release": {
            "status": "unknown",
            "environments": [],
            "reason": "尚未接入发布系统，发布状态无法从仓库确认。",
        },
        "known_gaps": ["未覆盖并发压测场景。"],
    }
    evidence = {
        "schema_version": 1,
        "id": "EVD-SAMPLE-001",
        "requirement": "REQ-SAMPLE-001",
        "acceptance": ["REQ-SAMPLE-001#AC-01", "REQ-SAMPLE-001#AC-02"],
        "spec_revision": "sha256:<Requirement 文件内容摘要；不一致即 stale>",
        "subject_revision": "sha256:<被验证实现的内容摘要>",
        "method": "targeted_unit_test",
        "environment": "local",
        "result": "passed",
        "artifact": {
            # record-evidence 把产物写在 Evidence 目录的 artifacts/ 下，示例得指向同一处。
            "path": f"{locations['evidence']}/artifacts/EVD-SAMPLE-001.txt",
            "digest": "sha256:<产物文件摘要>",
        },
        "created_at": "2026-01-01T00:00:00Z",
        "scope": {"modules": ["<模块 ID>"], "environments": ["local"]},
        "limitations": [
            "仅本地定向测试，不是 CI 结果。",
            "不证明生产实例健康或已经发布。",
            "AC-03 未覆盖。",
        ],
    }
    policy = {
        "schema_version": 1,
        "id": "POL-SAMPLE-001",
        "title": "示例：对外接口变更必须先改契约正本",
        "owner": "<填写 Manifest 中已声明的 Owner>",
        "status": "draft",
        "level": "MUST",
        "severity": "high",
        "scope": ["proto/**", "api/**"],
        "rule": "修改对外接口行为前，必须先更新契约正本文件；生成物不得作为契约正本被直接编辑。",
        "enforcement": {
            "type": "manual_review",
            "reviewer": "<评审角色，例如 接口 Owner>",
            "criteria": [
                "契约正本与实现的字段、必填性和错误码一致。",
                "破坏性变更已声明兼容窗口和迁移顺序。",
            ],
        },
    }
    waiver = {
        "schema_version": 1,
        "id": "WVR-SAMPLE-001",
        "policy": "POL-SAMPLE-001",
        "scope": ["<被豁免的具体路径或对象>"],
        "reason": "<为什么本次无法满足该规则>",
        "impact": "<不满足会带来什么风险>",
        "approved_by": "<具备权限的 Human 或审批角色；Agent 不得批准>",
        "compensating_controls": ["<例外期间的补偿措施>"],
        "expires_at": "2026-12-31",
        "follow_up": "<到期前必须完成的修复项>",
    }
    adr = "\n".join([
        "---", "schema_version: 1", "id: ADR-000", "title: 示例：选择单体数据库而非按服务拆库",
        "owner: <填写 Manifest 中已声明的 Owner>", "status: proposed",
        "requirements:", "  - REQ-SAMPLE-001", "policies:", "  - POL-SAMPLE-001", "---", "",
        "# ADR-000：示例决策标题", "",
        "> 这是示例，`samples/` 不被 `sources` 匹配，不会进入对象图。",
        f"> 正式 ADR 请放 `{locations['adrs']}/`，并使用真实的顺序 ID。", "",
        "## 背景", "", "当前面临什么约束和问题，有什么已知事实。", "",
        "## 决策", "", "选择了什么，适用范围是什么。", "",
        "## 考虑过的方案", "", "1. 方案 A：为什么没选。", "2. 方案 B：为什么没选。", "",
        "## 后果", "", "带来什么好处，付出什么代价，引入什么新风险。", "",
        "## 关联", "", "- Requirement：REQ-SAMPLE-001", "- Policy：POL-SAMPLE-001", "",
    ])
    dump = lambda data: json.dumps(data, ensure_ascii=False, indent=2)  # noqa: E731
    # 标签一律按 Manifest 的 sources 生成：示例路径和实际匹配范围对不上，
    # 照着抄就会得到一个永远进不了对象图的文件。
    # Requirement 和 Policy 用 md_objects 的转换器渲染，格式与 `new` 生成的、
    # 与检查器解析的完全一致，不在这里另写一份 markdown。
    return {
        "requirements": ("markdown", md_objects.to_markdown(requirement, "requirement")),
        "policies": ("markdown", md_objects.to_markdown(policy, "policy")),
        "adrs": ("markdown", adr),
        "deliveries": ("yaml", dump(delivery)),
        "evidence": ("yaml", dump(evidence)),
        "waivers": ("yaml", dump(waiver)),
    }


#: sources 类别 -> (示例文件名, 人读的对象名, ID 前缀, 谁来写)
SAMPLE_META = {
    "requirements": ("REQ-SAMPLE-001.md", "Requirement", "REQ-*",
                     "提出变更的人。Agent 可起草，但必须保持 `draft` 等 Owner 批准"),
    "policies": ("POL-SAMPLE-001.md", "Policy", "POL-*", "定规则的人，Owner 批准后才生效"),
    "adrs": ("ADR-SAMPLE-000.md", "ADR", "ADR-*", "做出该决策的人"),
    "deliveries": ("DLV-SAMPLE-001.yaml", "Delivery", "DLV-*",
                   "实现者写 change/scope/known_gaps，其余字段由工具维护"),
    "evidence": ("EVD-SAMPLE-001.yaml", "Evidence", "EVD-*",
                 "**不要手写**，由 `agent-friendly-repo record-evidence` 在真实执行验证时生成"),
    "waivers": ("WVR-SAMPLE-001.yaml", "Waiver", "WVR-*",
                "申请人起草，**有权限的 Human 批准**；Agent 不得批准"),
}


def sample_readme(kind: str, location: str, pattern: str, responsibility: str) -> str:
    """每个对象目录的 samples/README.md：这个目录放什么、怎么写、示例在旁边。"""
    filename, label, prefix, author = SAMPLE_META[kind]
    identifier = re.sub(r"[^a-z0-9._-]+", ".", f"sample.{location}.{kind}".lower()).strip(".")
    return "\n".join([
        "---",
        f"id: {identifier}",
        f"title: {label} 示例",
        f"summary: 说明 {location}/samples 中的 {label} 示例用途和复制方式。",
        "type: guide",
        f"tags: [samples, {kind}]",
        "related_repos: []",
        "status: active",
        f'updated: "{date.today().isoformat()}"',
        "---",
        "",
        f"# {label} 示例",
        "",
        GENERATED_NOTICE,
        "",
        f"上一级 [`{location}/`](../) 放本仓库的 {label}（`{prefix}`）：{responsibility}。",
        f"由谁来写：{author}。",
        "",
        "## 照着 " + f"[`{filename}`]({filename}) 写",
        "",
        f"1. 复制 `{filename}` 到 `{location}/`，改成真实的稳定 ID。",
        "2. 用本仓库的真实事实替换全部 `<...>` 占位内容。",
        "3. 运行 `agent-friendly-repo verify` 检查格式和引用。",
        "",
        f"也可以用 `agent-friendly-repo new {kind[:-1] if kind != 'adrs' else 'adr'} "
        "--title \"...\"` 直接生成骨架，ID 由工具分配。",
        "",
        "## 这个目录不是事实",
        "",
        f"`manifest.yaml` 的 `sources` 声明的是 `{pattern}`，glob **不递归**，",
        f"所以 `{location}/samples/` 里的东西永远不会进入对象图，也不会被检查器校验。",
        f"**不要**把 `{Path(filename).stem}` 这个示例 ID 用在正式对象上。",
        "",
    ])


def sample_directory_files(fix: FixContext) -> dict[str, str]:
    """启用的对象目录各自的 samples/：一份可抄的完整示例 + 一份目录说明。

    预建目录的顾虑原本是「git 不跟踪空目录」和「空模板会冒充真实对象」。
    放进真实示例后两条都不成立：目录非空所以跟得住，
    而示例在 `samples/` 子目录里，`sources` 的非递归 glob 匹配不到它。
    """
    declared = (getattr(fix.ctx, "manifest", None) or {}).get("sources") or {}
    resolved = commands_detect.resolve_object_sources(fix.repo)
    locations = resolved_object_locations(fix)
    alternative = alternative_object_models(fix)
    responsibilities = {kind: responsibility for _d, (_p, responsibility, kind)
                        in {**DOCS_OBJECT_LAYOUT}.items()}
    for _directory, (_prefix, responsibility, _tier, kind) in ENGINEERING_LAYOUT.items():
        if kind:
            responsibilities[kind] = responsibility
    files: dict[str, str] = {}
    live = live_verification(fix)
    for kind, (language, body) in sample_objects(locations, live=live).items():
        if kind in alternative or (live and kind == "evidence"):
            continue
        filename = SAMPLE_META[kind][0]
        location = locations[kind]
        patterns = declared.get(kind) or []
        pattern = str(patterns[0]) if isinstance(patterns, list) and patterns else resolved[kind]
        files[f"{location}/samples/{filename}"] = body if body.endswith("\n") else body + "\n"
        files[f"{location}/samples/README.md"] = sample_readme(
            kind, location, pattern, responsibilities.get(kind, "受 Schema 约束的工程对象"))
        del language
    return files


@fixer("CHK-NAV-003")
def _fix_engineering_layout(fix: FixContext) -> list[FixAction]:
    """建立工程目录、每个目录的用途说明、示例对象和整体目录树介绍。"""
    actions: list[FixAction] = []

    def add(relative: str, content: str, reason: str, note: str = "") -> None:
        """只在文件缺失时创建；已有文件视为目标仓库事实，不覆盖。"""
        if (fix.repo / relative).is_file():
            return
        actions.append(FixAction("CHK-NAV-003", "create", relative, reason, "low", content,
                                 make_diff(fix.repo, relative, content), note))

    def refresh(relative: str, content: str, reason: str, note: str = "") -> None:
        """派生文档：内容变了就刷新，保证不会静默过期。"""
        path = fix.repo / relative
        if read_text(path) == content:
            return
        actions.append(FixAction("CHK-NAV-003", "create" if not path.is_file() else "append",
                                 relative, reason, "low", content,
                                 make_diff(fix.repo, relative, content), note))

    root, root_note = resolve_engineering_root(fix)
    # standard 起启用的对象目录都预建，并各放一份可抄的完整示例 + 目录说明；fast 只建入口，不写 samples。
    # 示例在 samples/ 子目录里，sources 的 glob 不递归，因此不会被当成本仓库的事实；
    # 目录因为有真实内容而非空，git 跟得住，能随分支交付。
    if tier_allowed("standard", fix.mode):
        for relative, content in sample_directory_files(fix).items():
            add(relative, content, "预建对象目录并给出可照着写的示例",
                "samples/ 不被 manifest.sources 匹配，不会进入对象图")
    for directory, (responsibility, tier) in DOCS_LAYOUT.items():
        if not tier_allowed(tier, fix.mode):
            continue
        add(f"docs/{directory}/README.md",
            f"# {directory}/\n\n{responsibility}。\n\n"
            f"这里放**散文**，不放受 Schema 约束的工程对象——后者在 `{root}/`。\n\n"
            "本目录的实际内容需要人来写：工具不能推导出系统架构或运维流程，"
            "凭空生成只会得到一份看起来齐备、实际不可信的文档。\n",
            f"建立 docs/{directory}/ 并说明用途")
    # 派生文档必须"刷新"而不是"已存在就跳过"，否则 Manifest 改了它就静默过期。
    # 锚点内重算、锚点外保留，人补写的内容不会丢。
    refresh("docs/architecture/overview.md", architecture_document(fix),
            "刷新从 Manifest 派生的架构概览", "锚点内为派生内容；设计理由段由人维护")
    # CHK-NAV-003 是 L0：「一眼看懂每个目录放什么」在 fast 就得成立，
    # 否则 fast 出来的仓库有 docs/ 却没有任何说明它和 engineering/ 怎么分工。
    reasons = {f"{root}/README.md": ("刷新目录说明与 ID 规则", root_note),
               "docs/architecture/README.md": ("说明 docs/ 的边界：什么放这里、什么不放", "")}
    for relative, anchor, body, legacy in derived_pages(fix):
        content = derived_page(fix, relative, anchor, body, legacy)
        if content is None:
            actions.append(FixAction(
                "CHK-NAV-003", "manual", relative, "已有文件不含工具锚点，且与任何一版生成结果都不同", "none", None, "",
                f"可能含人工内容，不自动改写。需要工具托管时，在文件中加入 `<!-- agent-ready:begin {anchor} -->` 与"
                f" `<!-- agent-ready:end {anchor} -->` 锚点后重跑 fix；锚点外的内容不会被改动。"))
            continue
        refresh(relative, content, *reasons[relative])
    # 目录结构要放在根 README——那是人和 Agent 第一个打开的文件。
    readme = fix.repo / "README.md"
    if readme.is_file():
        body = repo_structure_body(fix)
        updated = upsert_anchor(read_text(readme), "REPO-TREE", body)
        if updated != read_text(readme):
            actions.append(FixAction("CHK-NAV-003", "append", "README.md",
                                     "在根 README 写入整仓目录结构说明", "low", updated,
                                     make_diff(fix.repo, "README.md", updated),
                                     "锚点段落，重跑只更新；锚点外的人工内容不动",
                                     anchor=("REPO-TREE", body, "md")))
    return actions


def fix_root(fix: FixContext) -> str:
    return resolve_engineering_root(fix)[0]


# --- TODO 清单与状态快照 ----------------------------------------------------

GENERATED_NOTICE = (
    "<!-- 本文件由 `agent-friendly-repo fix` 生成。agent-ready 锚点内的内容会在每次 fix 时重算；"
    "工具会发现锚点内的人工修改并拒绝覆盖，需移到锚点外或用 fix --force 覆盖；锚点外的内容由人维护，工具不会碰。 -->"
)
HUMAN_NOTE_PREFIX = ">"
TODO_STALE_HINT = "重新运行 fix 以刷新；快照与实际不符时不得按快照汇报状态。"
PLACEHOLDER_SCAN_SKIP = {".git", "node_modules", "vendor", "target", "dist", "build", "__pycache__", ".venv"}


#: 快照检查自身的状态由快照内容决定，计入指纹会自指循环，必须排除。
DIGEST_EXCLUDED = {"CHK-NAV-004", "CHK-RUN-001"}


#: 指纹只覆盖"结论"：每条检查在哪个等级、以什么严重度、得出什么状态——等级与阻塞项由它们决定。
DIGEST_FIELDS = ("id", "level", "severity", "status")
#: 未通过项额外计入 paths：它是"去哪儿处理"的位置，位置变了待办里的指引就过期了。
#: 通过项的 paths 只是"凭什么通过"的佐证（例如找到了哪些锁文件），不属于结论。
DIGEST_BLOCKED_FIELDS = ("paths",)


def scan_digest(results: dict[str, dict[str, Any]], mode: str | None = None) -> str:
    """扫描结果指纹，用来判断待办快照是否过期：任何一条检查的结论变化都会改变它。

    observation 不计入：它是给人看的描述，带着文件数、行数、命中条数这类随无关改动变化的数字
    （例如 CHK-SAFE-002 通过时写着"扫描了多少个文本文件"），计入的话新增任何文件都会把待办判为过期，
    而结论一个字没变。代价是未通过项的描述细节变化（例如缺的命令从一条变两条）不会单独判过期，
    下次 fix 刷新待办时随之更新；状态、等级、严重度或问题位置变化仍会判过期。
    """
    def conclusion(item: dict[str, Any]) -> dict[str, Any]:
        fields = DIGEST_FIELDS + (DIGEST_BLOCKED_FIELDS if item.get("status") in {"failed", "unknown"} else ())
        return {key: item.get(key) for key in fields}

    payload = json.dumps({
        "mode": mode,
        "checks": [conclusion(results[check_id]) for check_id in sorted(results)
                   if check_id not in DIGEST_EXCLUDED
                   # 可选检查组是否开启由调用参数决定，不能让开关本身把快照判为过期。
                   and not (results[check_id].get("detail") or {}).get("opt_in")],
    }, sort_keys=True, ensure_ascii=False)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _placeholder_definition(fix: FixContext, path: Path, content: str) -> bool:
    """识别模板源文件和历史说明，落到项目目录的模板副本仍需检查。"""
    if path.is_relative_to(fix.template_root):
        return True
    # 安装版扫描源码或随仓分发的 Skill 时，运行中的模板根目录可能在仓库之外。
    for parent in path.relative_to(fix.repo).parents:
        if parent.parts[-2:] == ("assets", "repo-template") and (fix.repo / parent.parent.parent / "SKILL.md").is_file():
            return True
    if path.name.endswith(".schema.json"):
        try:
            schema = json.loads(content)
        except ValueError:
            return False
        if isinstance(schema, dict) and re.fullmatch(
                r"https?://json-schema\.org/(?:draft/|draft-)\S+/schema#?", str(schema.get("$schema", ""))):
            return True
    return change_log.is_change_fragment(fix.repo, fix.ctx.manifest, path)


def placeholder_occurrences(fix: FixContext) -> list[dict[str, Any]]:
    """定位项目中待填写的占位和未解析 Owner，排除定义与变更记录。"""
    found: list[dict[str, Any]] = []
    root, _ = resolve_engineering_root(fix)
    self_reference = {f"{root}/TODO.md"}               # 清单里引用的是别处的占位，不是自己待填
    for relative in fix.ctx.tracked_files() + ["AGENTS.md", "README.md", f"{root}/manifest.yaml"]:
        path = fix.repo / relative
        if relative in self_reference or not path.is_file() \
                or set(Path(relative).parts) & PLACEHOLDER_SCAN_SKIP:
            continue
        if path.suffix not in {".md", ".yaml", ".yml", ".json", ""}:
            continue
        content = read_text(path)
        if PLACEHOLDER not in content and "pending_platform_mapping" not in content:
            continue
        if _placeholder_definition(fix, path, content):
            continue
        for number, line in enumerate(content.splitlines(), 1):
            # 行内代码里的占位符是"说明如何使用它"，不是待填内容。
            # 与 contains_unresolved_placeholder 用同一套剥离规则，避免两处判断不一致。
            if PLACEHOLDER in re.sub(r"`[^`]*`", "", line):
                found.append({"path": relative, "line": number, "kind": "placeholder",
                              "text": line.strip()[:90]})
            elif "pending_platform_mapping" in line:
                found.append({"path": relative, "line": number, "kind": "owner",
                              "text": "Owner 尚未映射到平台上的真实责任人"})
    unique: dict[tuple[str, int], dict[str, Any]] = {}
    for item in found:
        unique.setdefault((item["path"], item["line"]), item)
    return sorted(unique.values(), key=lambda item: (item["path"], item["line"]))


def _existing_human_notes(path: Path) -> dict[str, list[str]]:
    """保留人工写在每个 TODO 块下的引用行，重新生成时不冲掉。"""
    notes: dict[str, list[str]] = {}
    current: str | None = None
    for line in read_text(path).splitlines():
        match = re.search(r"<!-- todo:([A-Z0-9-]+) -->", line)
        if match:
            current = match.group(1)
            continue
        if current and line.startswith(HUMAN_NOTE_PREFIX):
            notes.setdefault(current, []).append(line)
        elif line.startswith("#"):
            current = None
    return notes


def reportable(results: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """快照和待办里显示的统计必须排除快照检查自身。

    否则：写快照前它是 failed，写完变 passed，等级和计数随之变化，
    内容永远不是不动点，每次 fix 都重写。
    """
    return {key: value for key, value in results.items() if key not in DIGEST_EXCLUDED}


def todo_document(fix: FixContext, root: str, actions: list[FixAction]) -> str:
    results = reportable(fix.results)
    notes = _existing_human_notes(fix.repo / f"{root}/TODO.md")
    digest = scan_digest(fix.results, fix.mode)
    revision = subprocess_revision(fix.repo)
    deferred = {action.check_id for action in actions if action.kind == "deferred"}

    blocked = [item for item in results.values() if item["status"] in {"failed", "unknown"}]
    blocked.sort(key=lambda item: (item["level"], item["severity"] != "error", item["id"]))
    placeholders = placeholder_occurrences(fix)
    done = [item for item in results.values() if item["status"] == "passed"]

    lines = [
        "# 接入待办",
        "",
        "> 本文件由 `fix` 生成。**每个条目下以 `>` 开头的行会在重新生成时保留**，",
        "> 可以用来写认领人和判断依据；锚点内其余内容由工具重算，发现人工修改时拒绝覆盖",
        "> （移到锚点外，或用 `fix --force` 覆盖）；锚点外完整保留。",
        "",
        f"- 扫描模式：`{fix.mode}`",
        f"- 仓库 revision：`{revision or '未知'}`",
        f"- 结果指纹：`{digest}`",
        f"- 已通过 {len(done)} 项，待处理 {len(blocked)} 项，占位待确认 {len(placeholders)} 处",
        "",
    ]

    if blocked:
        lines += ["## 待处理检查项", ""]
        for item in blocked:
            reason = "当前模式不处理，提高模式即可自动完成" if item["id"] in deferred else \
                     ("工具无法决定，需要人工处置" if item["fix"] == "manual" else "可由 fix 自动完成")
            lines += [
                f"### {item['id']} · {item['title']} <!-- todo:{item['id']} -->",
                "",
                f"- 等级 `{item['level']}`　严重度 `{item['severity']}`　类型：{reason}",
                f"- 观察：{item['observation']}",
            ]
            if item["paths"]:
                lines.append(f"- 位置：{'、'.join(f'`{path}`' for path in item['paths'][:4])}")
            lines.append("")
            lines += notes.get(item["id"], ["> 认领：　　判断依据："])
            lines.append("")
    else:
        lines += ["## 待处理检查项", "", "当前模式下没有待处理项。", ""]

    if placeholders:
        lines += [
            "## 待确认的占位内容", "",
            "以下位置的内容工具无法从仓库事实推导，**保持占位就不算事实**，必须由人填写：", "",
            "| 位置 | 类型 | 内容 |", "|---|---|---|",
        ]
        for item in placeholders[:40]:
            kind = "Owner 映射" if item["kind"] == "owner" else "待确认"
            text = item["text"].replace("|", "\\|")
            lines.append(f"| `{item['path']}:{item['line']}` | {kind} | {text} |")
        if len(placeholders) > 40:
            lines.append(f"| … | | 另有 {len(placeholders) - 40} 处未列出 |")
        lines.append("")

    lines += [
        "## 不要这样用", "",
        "- 不要把 `deferred`、`unknown`、`stale`、`[待确认]` 汇报成完成。",
        "- 不要因为本文件说「已通过」就跳过验证；结论以实际运行结果为准。",
        "- 本文件过期时以重新扫描的结果为准。" + TODO_STALE_HINT,
        "",
    ]
    existing = read_text(fix.repo / f"{root}/TODO.md")
    return upsert_anchor(existing, "TODO", "\n".join(lines))


def subprocess_revision(repo: Path) -> str | None:
    try:
        result = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                                capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() or None


def snapshot_body(fix: FixContext, root: str) -> str:
    """AGENTS.md 里的状态段。只放稳定的指针，不放等级、计数、revision 和指纹。

    AGENTS.md 每次会话被自动加载：易变数据写进去，每次 fix 都改写它，
    并行分支必然冲突，提交后又立即过期。状态只记录在 TODO.md。
    """
    return "\n".join([
        "## 接入状态",
        "",
        f"- 接入等级、待处理检查项、待确认占位和结果指纹只记录在 [`{root}/TODO.md`]({root}/TODO.md)，"
        "由 fix 刷新；本文件不复制这些会过期的数据。",
        "- 汇报或判断接入状态前，先运行 `agent-friendly-repo scan --repo .` 取当前结果；"
        "待办清单与扫描不一致时以扫描为准。",
    ])


@fixer("CHK-NAV-004")
def _fix_status_snapshot(fix: FixContext) -> list[FixAction]:
    return [action for action in (_fix_todo(fix), _fix_status_pointer(fix)) if action]


def _fix_todo(fix: FixContext) -> FixAction | None:
    """待办清单本身。内容由其余检查的结论决定，刷新阶段最后生成（见 refresh）。"""
    root, _ = resolve_engineering_root(fix)
    # TODO 清单需要知道哪些项因模式被推迟，因此复用一次完整 plan 的结果。
    sibling = plan(fix, only=None, _skip_snapshot=True)
    content = todo_document(fix, root, sibling)
    relative = f"{root}/TODO.md"
    if read_text(fix.repo / relative) == content:
        return None
    return FixAction("CHK-NAV-004", "create" if not (fix.repo / relative).is_file() else "append",
                     relative, "生成或刷新接入待办清单", "low", content,
                     make_diff(fix.repo, relative, content), "人工写的 `>` 引用行会被保留")


def _fix_status_pointer(fix: FixContext) -> FixAction | None:
    """AGENTS.md 里指向待办的稳定段落；不依赖检查结果，可与其他锚点同批写入。"""
    agents = fix.repo / "AGENTS.md"
    if not agents.is_file():
        return None
    body = snapshot_body(fix, resolve_engineering_root(fix)[0])
    updated = upsert_anchor(read_text(agents), "CHK-NAV-004", body)
    if updated == read_text(agents):
        return None
    return FixAction("CHK-NAV-004", "append", "AGENTS.md", "在 AGENTS.md 写入指向接入待办的状态段", "low", updated,
                     make_diff(fix.repo, "AGENTS.md", updated), "锚点段落，重跑只更新",
                     anchor=("CHK-NAV-004", body, "md"))


# --- 工程遗留台账 -----------------------------------------------------------

def _open_item_id(repo_name: str, index: int) -> str:
    slug = re.sub(r"[^A-Z0-9]+", "-", repo_name.upper()).strip("-") or "REPO"
    return f"OPI-{slug}-{index:03d}"


SEVERITY_BY_SOURCE = {
    "owner_unresolved": "high",
    "known_gap": "medium",
    "evidence_limitation": "low",
}


@fixer("CHK-OPEN-001")
def _fix_open_items(fix: FixContext) -> FixAction | None:
    """播种遗留台账。

    只从仓库里已经写下的事实提出候选（known_gaps、Evidence limitations、未解析 Owner），
    绝不替人判断遗留事项，也不替人承诺 Owner 和到期时间——这两项留 [待确认]，
    台账在人补齐之前不算有效，CHK-OPEN-001 会如实报出来。
    """
    import agent_ready
    root, note = resolve_engineering_root(fix)
    relative = f"{root}/open-items.yaml"
    if (fix.repo / relative).is_file():
        return None                                  # 台账由人维护，存在即不覆盖
    seedable = agent_ready.seedable_sources(fix.ctx)
    if not seedable:
        return None
    items = []
    for index, candidate in enumerate(seedable, 1):
        entry: dict[str, Any] = {
            "id": _open_item_id(fix.repo.name, index),
            "title": candidate["title"],
            "owner": PLACEHOLDER,
            "status": "open",
            "severity": SEVERITY_BY_SOURCE.get(candidate["source"], "medium"),
            "due_date": PLACEHOLDER,
            "source": candidate["source"],
            "source_ref": candidate["ref"],
        }
        reference = candidate["ref"]
        if reference.startswith("DLV-"):
            entry["related"] = {"deliveries": [reference]}
        elif reference.startswith("EVD-"):
            entry["related"] = {"evidence": [reference]}
        items.append(entry)

    header = "\n".join([
        "# 工程遗留台账",
        "#",
        "# 这份台账由**人**维护。fix 只做三件事：从 known_gaps、Evidence limitations 和",
        "# 未解析 Owner 播种候选项、校验有效性、把统计汇总进接入待办清单。",
        "#",
        "# 播种出来的条目 owner 和 due_date 是 [待确认]，**在人补齐之前台账不算有效**。",
        "# title 只是任务标签；权威描述仍在 source_ref 指向的对象里，不要在这里改写它。",
        "#",
        "# wont_fix 必须由具备权限的 Human 批准并写明处置结论；Agent 不得批准放弃。",
        "",
    ])
    import yaml
    body = yaml.safe_dump({"schema_version": 1, "items": items},
                          allow_unicode=True, sort_keys=False, width=100)
    content = header + body
    return FixAction("CHK-OPEN-001", "create", relative,
                     f"从 {len(items)} 项已知遗留播种台账", "low", content,
                     make_diff(fix.repo, relative, content),
                     (note + " 播种项的 Owner 和到期时间必须由人补齐后才生效。").strip())


# --- 架构概览（从 Manifest 模块声明派生） -----------------------------------

def architecture_overview(fix: FixContext) -> str:
    """从 Manifest 的模块声明生成模块地图。

    这里只搬运 Manifest 里已经存在的事实（路径、依赖、边界、Owner、检查入口），
    不编造架构意图——设计理由必须由人补写，工具推导不出来。
    """
    # plan 在任何写入之前一次性算完，此时本次将要创建的 Manifest 还不在磁盘上。
    # 回退到即将写入的那份，否则会生成一句"尚未声明模块"的废话文档。
    manifest = fix.ctx.manifest or manifest_document(fix)
    modules = [module for module in manifest.get("modules", []) or [] if isinstance(module, dict)]
    commands = fix.ctx.effective_commands()
    contracts = commands_detect.detect_contracts(fix.repo)

    lines = ["## 模块", "", "| 模块 | 路径 | 职责 | 依赖 | Owner | 验证入口 |", "|---|---|---|---|---|---|"]
    for module in modules:
        deps = "、".join(module.get("dependencies") or []) or "-"
        checks = "、".join(f"`{name}`" for name in module.get("checks") or []) or "-"
        lines.append(
            f"| `{module.get('id', '?')}` | `{module.get('path', '?')}` | {module.get('responsibility', PLACEHOLDER)} "
            f"| {deps} | {module.get('owner', PLACEHOLDER)} | {checks} |"
        )
    lines.append("")

    boundaries = [(module.get("id"), module.get("boundaries") or []) for module in modules]
    if any(items for _, items in boundaries):
        lines += ["## 边界约束", "", "改动跨越这些边界时必须扩大验证范围：", ""]
        for module_id, items in boundaries:
            for item in items:
                lines.append(f"- `{module_id}`：{item}")
        lines.append("")

    if contracts:
        lines += [
            "## 接口契约",
            "",
            "契约正本（**生成文件不是正本，不要直接编辑**）：",
            "",
            *[f"- `{pattern}`" for pattern in contracts],
            "",
        ]
    generated = commands_detect.detect_generated(fix.repo)
    if generated:
        lines += ["生成物：" + "、".join(f"`{item}`" for item in generated) + "。", ""]

    verify_argv = commands["verify"].get("argv") or []
    lines += [
        "## 验证",
        "",
        "```bash",
        " ".join(verify_argv) if verify_argv else "# 尚未绑定 verify 命令",
        "```",
        "",
        "改动范围到检查的映射见 `engineering/manifest.yaml` 的 `change_scopes`。",
    ]
    return "\n".join(lines)


ARCH_HUMAN_SECTION = "\n".join([
    "## 设计理由与演进",
    "",
    f"{PLACEHOLDER}：为什么是这个模块划分？放弃了哪些方案？已知的架构债是什么？",
    "",
    "> 本节在 agent-ready 锚点**之外**，由人维护，`fix` 不会覆盖。",
    "",
    "重要决策请记录为 ADR（见 `engineering/` 布局说明），而不是写在本文里——",
    "ADR 有稳定 ID 和状态，能被需求和规则引用。",
])


def architecture_document(fix: FixContext) -> str:
    """整页内容：锚点内是派生的模块地图，锚点外是人写的设计理由。"""
    existing = read_text(fix.repo / "docs/architecture/overview.md")
    if not existing:
        repository_id = re.sub(r"[^a-z0-9._-]+", "-", fix.repo.name.lower()).strip("._-") or "repository"
        existing = "\n".join([
            "---",
            f"id: {repository_id}.architecture-overview",
            f"title: {fix.repo.name} 架构概览",
            "summary: 从 Manifest 派生模块职责、边界、依赖、Owner 和验证入口。",
            "type: architecture",
            "tags: [architecture, modules, manifest]",
            "related_repos: []",
            "status: active",
            f'updated: "{date.today().isoformat()}"',
            "---",
            "",
            f"# {fix.repo.name} 架构概览",
            "",
            GENERATED_NOTICE,
            "",
            "",
            ARCH_HUMAN_SECTION,
            "",
        ])
    return upsert_anchor(existing, "ARCH-MAP", architecture_overview(fix))
