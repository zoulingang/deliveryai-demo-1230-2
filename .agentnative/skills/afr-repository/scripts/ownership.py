"""单仓与 monorepo 的 Owner、CODEOWNERS、Codebase OWNERS 确定性解析。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
from typing import Any, Iterable

import commands_detect
import yaml


CODEOWNERS_PATHS = ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", ".codebase/CODEOWNERS")
CODEBASE_OWNERS_PATH = "OWNERS"
UNRESOLVED_OWNERS = {"", "unresolved", "[待确认]"}
OWNER_TOKEN = re.compile(r"^(?:@[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?|[^\s@]+@[^\s@]+)$")
MODULE_OWNER_TOKEN = re.compile(
    r"^(?:@[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?|"
    r"[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)?|[^\s@]+@[^\s@]+)$"
)
UNRESOLVED_MODULE_OWNERS = {"unresolved", "unknown", "pending", "todo", "[待确认]"}


@dataclass(frozen=True)
class CodeOwnerRule:
    pattern: str
    owners: tuple[str, ...]
    line: int


@dataclass(frozen=True)
class CodeOwnersDocument:
    path: str | None
    rules: tuple[CodeOwnerRule, ...]
    problems: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class CodebaseOwnerRule:
    pattern: str
    owners: tuple[str, ...]
    approvals_required: int
    line: int
    no_parent: bool = False


@dataclass(frozen=True)
class CodebaseOwnersDocument:
    path: str | None
    rules: tuple[CodebaseOwnerRule, ...]
    problems: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class ModuleOwnerDocument:
    module_id: str
    path: str | None
    owners: tuple[str, ...]
    problems: tuple[dict[str, Any], ...]


def resolved_owner(entry: Any) -> bool:
    """判断 Manifest 中的责任主体是否已确认。

    owner_resolution 是后来增加的兼容字段：旧 Manifest 未声明时沿用已解析语义；显式标成
    pending_platform_mapping 时，即使 owner 已填写候选账号，也仍然视为未解析。
    """
    if not isinstance(entry, dict):
        return False
    owner = str(entry.get("owner", "")).strip()
    resolution = entry.get("owner_resolution", "resolved")
    return owner not in UNRESOLVED_OWNERS and "[待确认]" not in owner and resolution == "resolved"


def find_codeowners(repo: Path) -> str | None:
    return next((name for name in CODEOWNERS_PATHS if (repo / name).is_file()), None)


def has_codebase_owners(repo: Path) -> bool:
    """根 OWNERS 存在或本身是符号链接时都交给解析器判定。"""
    candidate = repo / CODEBASE_OWNERS_PATH
    return candidate.is_file() or candidate.is_symlink()


def is_monorepo(manifest: Any) -> bool:
    """只按显式 monorepo profile 启用局部 OWNER，避免把单仓的 src/tests 误判成 monorepo。"""
    if not isinstance(manifest, dict):
        return False
    repository = manifest.get("repository") or {}
    profile = str(repository.get("profile", "")).lower() if isinstance(repository, dict) else ""
    return "monorepo" in profile


def module_owner_path(module: Any) -> str | None:
    """返回模块目录内 OWNER 的仓库相对路径；越界路径返回 None。"""
    if not isinstance(module, dict):
        return None
    raw = str(module.get("path", "")).strip().replace("\\", "/")
    path = PurePosixPath(raw)
    if not raw or path.is_absolute() or ".." in path.parts:
        return None
    normalized = path.as_posix().strip("/")
    return "OWNER" if normalized in {"", "."} else f"{normalized}/OWNER"


def parse_module_owner(repo: Path, module: Any) -> ModuleOwnerDocument:
    """解析 `<module.path>/OWNER`。

    文件使用简单的逐行格式：每个非注释行一个账号、团队或邮箱，可声明多个 Owner。
    """
    module_id = str(module.get("id") or "?") if isinstance(module, dict) else "?"
    relative = module_owner_path(module)
    if relative is None:
        return ModuleOwnerDocument(module_id, None, (), ({"line": 0, "reason": "模块路径非法"},))
    candidate = repo / relative
    try:
        candidate.resolve().relative_to(repo.resolve())
    except (OSError, ValueError):
        return ModuleOwnerDocument(module_id, relative, (), ({"line": 0, "reason": "OWNER 路径越出仓库"},))
    if not candidate.is_file():
        return ModuleOwnerDocument(module_id, relative, (), ({"line": 0, "reason": "缺少 OWNER 文件"},))
    try:
        lines = candidate.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        return ModuleOwnerDocument(module_id, relative, (), ({"line": 0, "reason": type(error).__name__},))
    owners: list[str] = []
    problems: list[dict[str, Any]] = []
    for number, original in enumerate(lines, 1):
        content = original.split("#", 1)[0].strip()
        if not content:
            continue
        fields = content.split()
        if len(fields) != 1 or not MODULE_OWNER_TOKEN.fullmatch(fields[0]):
            problems.append({"line": number, "reason": "每个非注释行只能声明一个 Owner 标识"})
            continue
        owner = fields[0]
        if owner.lower() in UNRESOLVED_MODULE_OWNERS:
            problems.append({"line": number, "reason": "Owner 尚未解析"})
            continue
        if owner not in owners:
            owners.append(owner)
    if not owners and not problems:
        problems.append({"line": 0, "reason": "OWNER 文件没有有效 Owner"})
    return ModuleOwnerDocument(module_id, relative, tuple(owners), tuple(problems))


def parse_codeowners(repo: Path) -> CodeOwnersDocument:
    relative = find_codeowners(repo)
    if relative is None:
        return CodeOwnersDocument(None, (), ())
    rules: list[CodeOwnerRule] = []
    problems: list[dict[str, Any]] = []
    try:
        lines = (repo / relative).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        return CodeOwnersDocument(relative, (), ({"line": 0, "reason": type(error).__name__},))
    for number, original in enumerate(lines, 1):
        content = original.split("#", 1)[0].strip()
        if not content:
            continue
        fields = content.split()
        if len(fields) < 2:
            problems.append({"line": number, "reason": "缺少 Reviewer"})
            continue
        pattern, owners = fields[0], tuple(fields[1:])
        if pattern.startswith("!") or any(char in pattern for char in "[]\\"):
            problems.append({"line": number, "reason": "包含当前解析器不支持的 CODEOWNERS 语法"})
            continue
        if not pattern.strip("/"):
            problems.append({"line": number, "reason": "路径规则为空"})
            continue
        invalid = [owner for owner in owners if not OWNER_TOKEN.fullmatch(owner)]
        if invalid:
            problems.append({"line": number, "reason": "Reviewer 不是 @账号、@组织/团队或邮箱"})
            continue
        rules.append(CodeOwnerRule(pattern, owners, number))
    return CodeOwnersDocument(relative, tuple(rules), tuple(problems))


def _yaml_mapping_entry_lines(node: Any, key: str) -> tuple[int, ...]:
    """返回顶层映射 ``key`` 下各条目 key 的真实 YAML 行号。"""
    if not isinstance(node, yaml.MappingNode):
        return ()
    for key_node, value_node in node.value:
        if (isinstance(key_node, yaml.ScalarNode) and key_node.value == key
                and isinstance(value_node, yaml.MappingNode)):
            return tuple(entry_key.start_mark.line + 1 for entry_key, _ in value_node.value)
    return ()


def _yaml_mapping_key_line(node: Any, key: str) -> int:
    """返回顶层映射 key 的真实 YAML 行号，不存在时返回 0。"""
    if not isinstance(node, yaml.MappingNode):
        return 0
    for key_node, _ in node.value:
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
            return key_node.start_mark.line + 1
    return 0


def _codebase_reviewers(value: Any, line: int, problems: list[dict[str, Any]]) -> tuple[str, ...] | None:
    if not isinstance(value, list):
        problems.append({"line": line, "reason": "reviewers 必须是数组"})
        return None
    invalid = [owner for owner in value
               if not isinstance(owner, str) or not MODULE_OWNER_TOKEN.fullmatch(owner)]
    if invalid:
        problems.append({"line": line, "reason": "reviewer 不是 Codebase 账号、团队或邮箱"})
        return None
    return tuple(value)


def _codebase_approvals(value: Any, line: int, problems: list[dict[str, Any]]) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        problems.append({"line": line, "reason": "approvals_required 必须是非负整数"})
        return None
    return value


def parse_codebase_owners(repo: Path) -> CodebaseOwnersDocument:
    """解析 Codebase 根 ``OWNERS`` YAML；其他托管平台不会调用这个入口。"""
    relative = CODEBASE_OWNERS_PATH
    candidate = repo / relative
    if not has_codebase_owners(repo):
        return CodebaseOwnersDocument(None, (), ())
    try:
        candidate.resolve().relative_to(repo.resolve())
    except (OSError, ValueError):
        return CodebaseOwnersDocument(relative, (), ({"line": 0, "reason": "OWNERS 路径越出仓库"},))
    if not candidate.is_file():
        return CodebaseOwnersDocument(relative, (), ({"line": 0, "reason": "OWNERS 不是可读取文件"},))
    try:
        content = candidate.read_text(encoding="utf-8")
        syntax = yaml.compose(content, Loader=yaml.SafeLoader)
        document = yaml.safe_load(content)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        return CodebaseOwnersDocument(relative, (), ({"line": 0, "reason": type(error).__name__},))
    if not isinstance(document, dict):
        return CodebaseOwnersDocument(relative, (), ({"line": 0, "reason": "OWNERS 必须是对象"},))
    patterns_value = document.get("patterns")
    if "patterns" in document and not isinstance(patterns_value, dict):
        return CodebaseOwnersDocument(
            relative, (), ({"line": _yaml_mapping_key_line(syntax, "patterns"), "reason": "patterns 必须是对象"},)
        )
    patterns = patterns_value or {}
    pattern_lines = _yaml_mapping_entry_lines(syntax, "patterns")
    rules: list[CodebaseOwnerRule] = []
    problems: list[dict[str, Any]] = []

    default_reviewers: tuple[str, ...] | None = None
    default_approvals: int | None = None
    if "reviewers" in document:
        default_reviewers = _codebase_reviewers(
            document["reviewers"], _yaml_mapping_key_line(syntax, "reviewers"), problems
        )
    if "approvals_required" in document:
        default_approvals = _codebase_approvals(
            document["approvals_required"], _yaml_mapping_key_line(syntax, "approvals_required"), problems
        )

    # 顶层默认规则在存在模块覆盖时仍覆盖其他目录。
    if default_reviewers is not None and default_approvals is not None:
        rules.append(CodebaseOwnerRule("**", default_reviewers, default_approvals, 0))

    # Codebase 允许只在顶层声明仓库默认值；规范化成全仓规则，后续匹配逻辑保持一处。
    if not patterns:
        line = (_yaml_mapping_key_line(syntax, "reviewers")
                or _yaml_mapping_key_line(syntax, "approvals_required"))
        if "reviewers" not in document:
            problems.append({"line": line, "reason": "reviewers 必须是数组"})
        if "approvals_required" not in document:
            problems.append({"line": line, "reason": "approvals_required 必须是非负整数"})
        return CodebaseOwnersDocument(relative, tuple(rules), tuple(problems))

    for ordinal, (pattern, entry) in enumerate(patterns.items(), 1):
        number = pattern_lines[ordinal - 1] if ordinal <= len(pattern_lines) else ordinal
        if not isinstance(pattern, str) or not pattern.strip("/"):
            problems.append({"line": number, "reason": "路径规则必须是非空字符串"})
            continue
        if pattern.startswith("!") or any(char in pattern for char in "[]\\"):
            problems.append({"line": number, "reason": "包含当前解析器不支持的 OWNERS glob 语法"})
            continue
        if not isinstance(entry, dict):
            problems.append({"line": number, "reason": "规则配置必须是对象"})
            continue
        reviewers = (default_reviewers if "reviewers" not in entry
                     else _codebase_reviewers(entry["reviewers"], number, problems))
        approvals = (default_approvals if "approvals_required" not in entry
                     else _codebase_approvals(entry["approvals_required"], number, problems))
        if reviewers is None:
            if "reviewers" not in entry and "reviewers" not in document:
                problems.append({"line": number, "reason": "reviewers 必须是数组"})
            continue
        if approvals is None:
            if "approvals_required" not in entry and "approvals_required" not in document:
                problems.append({"line": number, "reason": "approvals_required 必须是非负整数"})
            continue
        no_parent = entry.get("no_parent", False)
        if not isinstance(no_parent, bool):
            problems.append({"line": number, "reason": "no_parent 必须是布尔值"})
            continue
        rules.append(CodebaseOwnerRule(pattern, tuple(reviewers), approvals, number, no_parent))
    return CodebaseOwnersDocument(relative, tuple(rules), tuple(problems))


def _rule_patterns(pattern: str) -> tuple[str, ...]:
    stripped = pattern.lstrip("/")
    directory = stripped.endswith("/")
    stripped = stripped.rstrip("/")
    base = stripped if pattern.startswith("/") or "/" in stripped else f"**/{stripped}"
    if directory:
        return (f"{base}/**/*",)
    # glob_regex 的 ** 消费目录片段，末尾补 * 才能消费后代文件名。
    return (f"{base}/*" if base == "**" or base.endswith("/**") else base,)


def _normalized_relative(relative: str) -> str:
    normalized = PurePosixPath(relative).as_posix()
    normalized = normalized[2:] if normalized.startswith("./") else normalized.lstrip("/")
    return normalized


def _compiled_rule_patterns(rule: CodeOwnerRule | CodebaseOwnerRule) -> tuple[re.Pattern[str], ...]:
    patterns = _rule_patterns(rule.pattern)
    if isinstance(rule, CodebaseOwnerRule) and not any(char in rule.pattern for char in "*?["):
        # Codebase 的裸目录路径覆盖后代文件；不改变 CODEOWNERS 的通用 glob 语义。
        patterns = (*patterns, *_rule_patterns(rule.pattern.rstrip("/") + "/"))
    return tuple(commands_detect.glob_regex(pattern) for pattern in patterns)


def rule_matches(rule: CodeOwnerRule | CodebaseOwnerRule, relative: str) -> bool:
    """按 CODEOWNERS 的根路径、无斜杠任意层级及目录继承语义匹配一个文件。"""
    normalized = _normalized_relative(relative)
    if not normalized:
        return False
    # 普通 glob 只匹配完整文件路径；只有尾随 / 的目录规则展开为递归后代匹配。
    return any(pattern.match(normalized) for pattern in _compiled_rule_patterns(rule))


def effective_owners(document: CodeOwnersDocument, relative: str) -> tuple[str, ...]:
    """返回最后一条命中规则的 Reviewer；CODEOWNERS 后匹配规则优先。"""
    owners: tuple[str, ...] = ()
    for rule in document.rules:
        if rule_matches(rule, relative):
            owners = rule.owners
    return owners


def _active_codebase_rules(rules, compiled, normalized):
    matched = [index for index, patterns in enumerate(compiled)
               if any(pattern.match(normalized) for pattern in patterns)]
    matched.sort(key=lambda index: rules[index].pattern.strip("/").count("/"))
    active = []
    for index in matched:
        if rules[index].no_parent:
            active.clear()
        active.append(index)
    return [index for index in active if rules[index].owners and rules[index].approvals_required >= 1]


def effective_codebase_owners(document: CodebaseOwnersDocument, relative: str) -> tuple[str, ...]:
    """按目录覆盖与 no_parent 解析当前文件的有效批准人。"""
    compiled = tuple(_compiled_rule_patterns(rule) for rule in document.rules)
    active = _active_codebase_rules(document.rules, compiled, _normalized_relative(relative))
    return tuple(dict.fromkeys(owner for index in active for owner in document.rules[index].owners))


def codebase_coverage(
    document: CodebaseOwnersDocument, files: Iterable[str]
) -> tuple[tuple[CodebaseOwnerRule, ...], tuple[str, ...]]:
    """规则只编译一次，按同一继承语义统计实际覆盖，零批准的覆盖不算门禁。"""
    rules = tuple(rule for rule in document.rules
                  if (rule.owners and rule.approvals_required >= 1) or rule.no_parent)
    compiled = tuple(_compiled_rule_patterns(rule) for rule in rules)
    matched_rule_indexes: set[int] = set()
    matched_files: list[str] = []
    for relative in files:
        normalized = _normalized_relative(relative)
        if not normalized:
            continue
        active = _active_codebase_rules(rules, compiled, normalized)
        if active:
            matched_rule_indexes.update(active)
            matched_files.append(relative)
    return tuple(rules[index] for index in sorted(matched_rule_indexes)), tuple(matched_files)


def owning_module(modules: Iterable[Any], relative: str) -> dict[str, Any] | None:
    """按最长路径前缀把文件归属到 Manifest 模块，支持根模块和嵌套模块。"""
    normalized = PurePosixPath(relative).as_posix()
    normalized = normalized[2:] if normalized.startswith("./") else normalized.lstrip("/")
    candidates: list[tuple[int, dict[str, Any]]] = []
    for module in modules:
        if not isinstance(module, dict):
            continue
        path = PurePosixPath(str(module.get("path", ""))).as_posix().strip("/")
        if path in {"", "."}:
            candidates.append((0, module))
        elif normalized == path or normalized.startswith(path + "/"):
            candidates.append((len(path.split("/")), module))
    return max(candidates, key=lambda item: item[0])[1] if candidates else None
