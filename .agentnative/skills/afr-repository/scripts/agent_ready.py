#!/usr/bin/env python3
"""Agent Ready 检查引擎：加载声明式检查目录并对目标仓库求值。

规则语义只存在于 checklist/agent-ready-v0.1.yaml；这里只实现 detector。
检测全部只读，不写目标仓库。
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import posixpath
import re
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import unquote, urlsplit

import ai_review
import anchors
import api_checks
import commands_detect
import change_log
import agents_content
import distribution
import execution
import knowledge
import ownership
import pnpm_evidence
import startup
import shared_knowledge

MODES = ("fast", "standard", "deep")
MODE_RANK = {name: index for index, name in enumerate(MODES)}
PLACEHOLDER = "[待确认]"

PASSING = {"passed", "not_applicable"}
BLOCKING = {"failed", "unknown"}

SECRET_IGNORE_PATTERNS = (".env", ".env.*", "*.pem", "*.key", "*.p12", "id_rsa",
                          ".DS_Store", "Thumbs.db")
SECRET_ASSIGN_RULE = "疑似硬编码凭据"
SECRET_BARE_RULE = "疑似硬编码凭据（裸赋值）"
#: 只有这两类启发式规则允许逐处豁免；格式明确的密钥和高熵值不在其中。
SECRET_EXEMPTIBLE_RULES = {SECRET_ASSIGN_RULE, SECRET_BARE_RULE}
SECRET_CONTENT_PATTERNS = (
    # 头部之后必须紧跟密钥正文（含 JSON 里的字面 \n）；只出现头部字符串的是格式校验代码，不是私钥。
    # 允许缩进（YAML 块标量、dedent）和加密 PEM 的 Proc-Type/DEK-Info 头行。
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:\r?\n|\\n)"
                r"(?:[ \t]*[A-Za-z-]+:[^\n]*(?:\r?\n|\\n))*(?:[ \t]*(?:\r?\n|\\n))?[ \t]*[A-Za-z0-9+/=]{40,}"), "明文私钥"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub Token"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "Slack Token"),
    # 带引号的赋值。
    (re.compile(r"(?i)\b[A-Za-z0-9_]*(?:api[_-]?key|secret|password|passwd|token|credential)[A-Za-z0-9_]*\s*[:=]\s*[\"'][A-Za-z0-9/+_-]{20,}[\"']"), SECRET_ASSIGN_RULE),
    # 裸赋值，例如 shell/dotenv 里的 XXX_TOKEN=<32 位十六进制>。缺了这类会漏掉 CI 脚本中的凭据。
    # 源码里字符串必须带引号，裸右值是变量或表达式；SECRET_CODE_SUFFIXES 里只对 // 与 /* */ 注释行应用。
    (re.compile(r"(?im)^[^#\n]*\b[A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password|credential)[A-Za-z0-9_]*\s*=\s*[A-Za-z0-9/+_-]{20,}\s*$"), SECRET_BARE_RULE),
)
#: 只在脚本和配置里生效的"值形态"规则：变量名可能完全没有关键词（真实案例里是 `sk=`），
#: 只能从值本身识别。限定文件类型 + 排除校验和，把误报控制在可接受范围。
SECRET_SHAPE_SUFFIXES = {".sh", ".bash", ".zsh", ".env", ".envrc", ".cfg", ".ini", ".conf", ".properties"}
SECRET_SHAPE_PATTERN = re.compile(
    r"(?im)^[^#\n]{0,40}\b[A-Za-z_][A-Za-z0-9_]{0,20}\s*=\s*[\"']?([0-9a-f]{32,64}|[A-Za-z0-9+/]{40,}={0,2})[\"']?\s*$"
)
#: 校验和、提交号和摘要长得像凭据但不是。
SECRET_SHAPE_EXCLUDE = re.compile(r"(?i)(sha\d*|md5|checksum|digest|commit|revision|rev|hash|etag|version|id)\s*=")


def _shape_hit(relative: str, content: str) -> bool:
    if Path(relative).suffix.lower() not in SECRET_SHAPE_SUFFIXES:
        return False
    for match in SECRET_SHAPE_PATTERN.finditer(content):
        line = match.group(0)
        if SECRET_SHAPE_EXCLUDE.search(line) or SECRET_FALSE_POSITIVES.search(line):
            continue
        return True
    return False


#: 明显是占位或引用而不是真实凭据的赋值，避免把 ${VAR}、__TEMPLATE__ 和示例值报成泄漏。
SECRET_FALSE_POSITIVES = re.compile(
    r"(?i)(\$\{|\$[A-Za-z_]|<[a-z_-]+>|__[A-Z0-9_]+__|[=:]\s*[\"']?(?:/|\./|~/)|_(?:FILE|PATH|DIR)\s*[=:]|\bexample\b|\bplaceholder\b|\bchangeme\b|x{8,}|\bnull\b|\byour[_-])"
)
SECRET_CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".kts", ".rs",
                        ".rb", ".php", ".cs", ".swift", ".scala", ".c", ".cc", ".cpp", ".h", ".hpp", ".dart"}
#: 豁免标记必须写在真正的注释里。先匹配字符串，字符串中的注释符号就不会被当成注释。
#: 不在这两组里的文件类型（JSON、txt、ini 等）没有可靠的行尾注释，不支持豁免。
SECRET_HASH_SUFFIXES = {".py", ".rb", ".sh", ".bash", ".zsh", ".env", ".envrc", ".yaml", ".yml", ".toml", ".mk", ".tf"}
SECRET_HASH_COMMENT = re.compile(
    r"\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|(?<!\S)#(?P<comment>[^\n]*)")
SECRET_SLASH_COMMENT = re.compile(
    r"`[^`]*`|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|//(?P<comment>[^\n]*)|/\*(?P<block>[\s\S]*?)\*/")
SECRET_ALLOW_MARKER = re.compile(r"(?<!\S)(?:gitleaks:allow|(?P<nosec>#nosec)(?P<rules>(?:[ \t,]+G\d{3})*))(?![\w-])"
                                 r"(?:[ \t]+--[ \t]*(?P<reason>[^\n]*))?")
#: 赋值后面带豁免标记的行尾注释。裸赋值和高熵值规则要求值在行尾，匹配前须先去掉这段注释。
SECRET_ALLOW_TAIL = re.compile(r"(?<=\S)[ \t]+(?:#|//|/\*)[^\n]*(?:gitleaks:allow|#nosec)[^\n]*")
#: 理由会写进报告，因此按更宽的条件检查，不排除示例值。
SECRET_IN_REASON = re.compile(
    r"(?i)(?:key|secret|password|passwd|token|credential)\w*\s*[:=]\s*[\"']?[A-Za-z0-9/+_-]{20,}"
    r"|[0-9a-f]{32,}|[A-Za-z0-9+/]{40,}")
HTTP_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]+$")
#: 测试目录里值本身就自称测试或替身的，列为需人工确认，不计入失败。
SECRET_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|specs?|__tests__|fixtures?|testdata)/|(?:^|/)test_[^/]*$|_test\.\w+$|\.(?:test|spec)\.\w+$")
SECRET_FIXTURE_VALUE = re.compile(r"(?i)test|fake|dummy|mock|sample|fixture|offline|synthetic|canary|sentinel|redact|leak")
TOOLCHAIN_PINS = (
    ".python-version", ".nvmrc", ".node-version", ".tool-versions", "rust-toolchain",
    "rust-toolchain.toml", ".ruby-version", ".go-version", ".sdkmanrc", "mise.toml",
)
LOCKFILES = (
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock",
    "poetry.lock", "uv.lock", "Pipfile.lock", "requirements.txt", "go.sum",
    "Cargo.lock", "composer.lock", "gradle.lockfile",
)
GO_LOCKFILE_IGNORED_DIRS = frozenset({
    ".git", ".cache", ".venv", "__pycache__", "build", "cache", "caches",
    "dist", "mod-cache", "node_modules", "output", "target", "temp", "tmp",
    "vendor", "venv",
})
BOUNDARY_HINTS = ("不得", "禁止", "不要", "边界", "不提交", "不推送", "MUST NOT", "never", "do not")
class CatalogError(Exception):
    """检查目录本身损坏，属于 Kit 安装问题。"""


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


# --- 检查目录 ---------------------------------------------------------------

ASSESSMENTS = {
    "maturity": "agent-ready-v0.1.yaml",
    "base": "agent-base-v0.1.yaml",
}


def catalog_path(project_root: Path, assessment: str = "maturity") -> Path:
    if assessment not in ASSESSMENTS:
        raise CatalogError(f"未知检测方案：{assessment}")
    return project_root / "checklist" / ASSESSMENTS[assessment]


def maturity_profile_path(repo: Path, assessment: str = "maturity") -> Path:
    catalog_path(repo, assessment)  # 统一验证方案名，不允许任意文件路径。
    return repo / ".agentnative" / "config" / f"repository-{assessment}.yaml"


def _load_yaml_mapping(path: Path, label: str) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as error:  # pragma: no cover - 依赖已在 pyproject 声明
        raise CatalogError("缺少 PyYAML 运行时依赖。") from error
    try:
        data = yaml.safe_load(read_text(path))
    except yaml.YAMLError as error:
        raise CatalogError(f"{path}: {label} YAML 非法：{error}") from error
    if not isinstance(data, dict):
        raise CatalogError(f"{path}: {label}必须是对象。")
    return data


def load_catalog(project_root: Path, assessment: str = "maturity") -> dict[str, Any]:
    path = catalog_path(project_root, assessment)
    if not path.is_file():
        raise CatalogError(f"缺少检查目录：{path}")
    data = _load_yaml_mapping(path, "检查目录")
    if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
        raise CatalogError(f"{path}: 检查目录结构非法。")
    if assessment == "base":
        definition = data.get("assessment")
        if (not isinstance(definition, dict) or definition.get("id") != assessment
                or not all(isinstance(definition.get(key), str) and definition[key].strip()
                           for key in ("title", "tag"))):
            raise CatalogError(f"{path}: 基础检测清单必须声明 assessment.id、title 和 tag。")
    seen: set[str] = set()
    if data.get("grading_unit", "rules") not in {"rules", "criteria"}:
        raise CatalogError(f"{path}: grading_unit 必须为 rules 或 criteria。")
    if data.get("progression_scope", "dimensions") not in {"dimensions", "level"}:
        raise CatalogError(f"{path}: progression_scope 必须为 dimensions 或 level。")
    if not isinstance(data.get("pass_threshold"), (int, float)) or not 0 < data["pass_threshold"] <= 1:
        raise CatalogError(f"{path}: pass_threshold 必须是 (0, 1] 内的比例。")
    levels = data.get("levels")
    implemented_levels = data.get("implemented_levels")
    if not isinstance(levels, list) or levels[:1] != ["L1"]:
        raise CatalogError(f"{path}: levels 必须从 L1 开始声明。")
    if not isinstance(implemented_levels, list) or not implemented_levels:
        raise CatalogError(f"{path}: implemented_levels 必须声明至少一个检测等级。")
    if any(level not in levels or level == "L1" for level in implemented_levels):
        raise CatalogError(f"{path}: implemented_levels 包含未声明或不可检测的等级。")
    for check in data["checks"]:
        if not isinstance(check, dict) or not check.get("id"):
            raise CatalogError(f"{path}: 检查项缺少 id。")
        if check["id"] in seen:
            raise CatalogError(f"{path}: 检查 ID 重复：{check['id']}")
        seen.add(check["id"])
        level = check.get("level")
        if level not in implemented_levels or not check["id"].startswith(f"{level}-"):
            raise CatalogError(f"{path}: 检查 ID 与 implemented_levels 不一致：{check['id']}")
        if not check.get("title") or not check.get("acceptance"):
            raise CatalogError(f"{path}: {check['id']} 缺少文档原文标题或检查细则。")
        for key in ("intent_evidence", "decision_evidence", "guidance_evidence"):
            if key not in check:
                continue
            policy = check[key]
            if not isinstance(policy, dict) or not isinstance(policy.get("paths"), list) or not policy["paths"]:
                raise CatalogError(f"{path}: {key}.paths 必须为非空数组")
            if "same_paragraph" in policy and (
                not isinstance(policy["same_paragraph"], bool) or not policy.get("prose_only")
            ):
                raise CatalogError(f"{path}: {key}.same_paragraph 须为布尔值且启用正文匹配")
            excluded = policy.get("exclude_paths", [])
            criteria_patterns = policy.get("criteria_patterns", {})
            if not isinstance(excluded, list) or not isinstance(criteria_patterns, dict):
                raise CatalogError(f"{path}: {key} 的排除路径或细则模式结构非法")
            if not all(isinstance(value, str) and value for value in policy["paths"] + excluded):
                raise CatalogError(f"{path}: {key} 的路径必须为非空字符串")
            groups = list(criteria_patterns.values())
            if "patterns" in policy:
                groups.append(policy["patterns"])
            if not groups or any(not isinstance(group, list) or not group or
                                 not all(isinstance(value, str) and value for value in group)
                                 for group in groups):
                raise CatalogError(f"{path}: {key} 必须声明非空匹配模式")
            try:
                for pattern in [value for group in groups for value in group] + (
                        [policy["identity_pattern"]] if "identity_pattern" in policy else []):
                    re.compile(pattern)
            except (re.error, TypeError) as error:
                raise CatalogError(f"{path}: {key} 模式非法：{error}") from error
        if "design_patterns" in check:
            patterns = check["design_patterns"]
            if not isinstance(patterns, list) or not patterns or not all(
                    isinstance(pattern, str) and pattern for pattern in patterns):
                raise CatalogError(f"{path}: 接口规范模式必须为非空字符串数组")
            try:
                for pattern in patterns:
                    re.compile(pattern)
            except re.error as error:
                raise CatalogError(f"{path}: 接口规范模式非法：{error}") from error
        if "api_detection" in check:
            try:
                api_checks.validate_policy(check["api_detection"])
            except ValueError as error:
                raise CatalogError(f"{path}: {check['id']} 的 API 检测配置非法：{error}") from error
        if "skip" in check and not isinstance(check["skip"], bool):
            raise CatalogError(f"{path}: {check['id']} 的 skip 必须是布尔值。")
        criteria = check.get("criteria")
        if not isinstance(criteria, list) or not criteria:
            raise CatalogError(f"{path}: {check['id']} 缺少结构化检查细则。")
        criterion_ids: set[str] = set()
        for criterion in criteria:
            if not isinstance(criterion, dict) or not criterion.get("id") or not criterion.get("text"):
                raise CatalogError(f"{path}: {check['id']} 存在缺少 id 或 text 的检查细则。")
            if criterion["id"] in criterion_ids:
                raise CatalogError(f"{path}: {check['id']} 的检查细则 ID 重复：{criterion['id']}")
            criterion_ids.add(criterion["id"])
            if "skip" in criterion and not isinstance(criterion["skip"], bool):
                raise CatalogError(
                    f"{path}: {check['id']}/{criterion['id']} 的 skip 必须是布尔值。"
                )
            detector_id = criterion.get("detector")
            if not isinstance(detector_id, str) or not detector_id:
                raise CatalogError(
                    f"{path}: {check['id']}/{criterion['id']} 缺少 detector。"
                )
            if detector_id != "repository-evidence" and detector_id not in DETECTORS:
                raise CatalogError(
                    f"{path}: {check['id']}/{criterion['id']} 引用了未注册 detector：{detector_id}。"
                )
            if "measure_duration" in criterion and (
                    not isinstance(criterion["measure_duration"], bool) or "check_run_pattern" not in criterion):
                raise CatalogError(f"{path}: measure_duration 必须为布尔值并配有 check_run_pattern")
            if "accept_declaration" in criterion and (
                not isinstance(criterion["accept_declaration"], bool)
                or not check.get("guidance_evidence", {}).get("same_paragraph")
                or criterion["id"] not in check["guidance_evidence"]["criteria_patterns"]
            ):
                raise CatalogError(f"{path}: accept_declaration 须为布尔值并声明对应的同段正文条件")
            if "platform_patterns" in criterion:
                patterns = criterion["platform_patterns"]
                if (not criterion.get("accept_declaration") or not isinstance(patterns, list)
                        or len(patterns) < 2 or not all(isinstance(p, str) and p.strip() for p in patterns)):
                    raise CatalogError(f"{path}: platform_patterns 须启用声明，并指定能力和平台归属模式")
                try:
                    for pattern in patterns:
                        re.compile(pattern)
                except re.error as exc:
                    raise CatalogError(f"{path}: platform_patterns 非法") from exc
            if "check_run_pattern" in criterion:
                if not isinstance(criterion["check_run_pattern"], str) or not criterion["check_run_pattern"].strip():
                    raise CatalogError(f"{path}: check_run_pattern 必须为非空字符串")
                try:
                    re.compile(criterion["check_run_pattern"])
                except (TypeError, re.error) as error:
                    raise CatalogError(f"{path}: check_run_pattern 模式非法") from error
            definition = criterion.get("evidence")
            if isinstance(definition, dict) and "plain_patterns" in definition:
                patterns = definition["plain_patterns"]
                if not isinstance(patterns, list) or not all(isinstance(v, str) and v for v in patterns):
                    raise CatalogError(f"{path}: plain_patterns 必须是非空字符串组成的数组")
                try:
                    for pattern in patterns:
                        re.compile(pattern)
                except re.error as error:
                    raise CatalogError(f"{path}: plain_patterns 模式非法") from error
            if detector_id == "repository-evidence":
                evidence = criterion.get("evidence")
                patterns = evidence.get("paths") if isinstance(evidence, dict) else None
                if (not isinstance(patterns, list) or not patterns
                        or not all(isinstance(pattern, str) and pattern for pattern in patterns)):
                    raise CatalogError(
                        f"{path}: {check['id']}/{criterion['id']} 的 repository-evidence "
                        "必须声明非空字符串 paths。"
                    )
                for key in ("terms_any", "terms_all"):
                    terms = evidence.get(key, [])
                    if not isinstance(terms, list) or not all(isinstance(term, str) for term in terms):
                        raise CatalogError(
                            f"{path}: {check['id']}/{criterion['id']} 的 {key} 必须是字符串数组。"
                        )
                for flag in ("affirmative", "document", "path_scoped_ci", "ci_invocations_only", "git_index_only"):
                    if flag in evidence and not isinstance(evidence[flag], bool):
                        raise CatalogError(f"{path}: {check['id']}/{criterion['id']} 的 {flag} 必须是布尔值。")
                if evidence.get("git_index_only") and set(evidence) - {"paths", "git_index_only"}:
                    raise CatalogError(f"{path}: git_index_only 仅用于按 paths 判断文件是否纳入 Git。")
                if "environment" in evidence and (
                    not isinstance(evidence["environment"], bool)
                    or evidence.get("document") is not True
                ):
                    raise CatalogError(
                        f"{path}: {check['id']}/{criterion['id']} 的 environment 必须是布尔值且启用 document。"
                    )
                if "update_configs" in evidence:
                    configs = evidence["update_configs"]
                    if (not isinstance(configs, dict) or not configs or set(configs) - {"dependabot", "renovate"}
                            or any(not isinstance(names, list) or not names
                                   or not all(isinstance(name, str) and name for name in names)
                                   for names in configs.values())):
                        raise CatalogError(f"{path}: {check['id']} 的更新工具配置路径无效。")
                if "go_signals" in evidence:
                    signals = evidence["go_signals"]
                    if (not isinstance(signals, dict) or not isinstance(signals.get("path_terms"), list)
                            or not signals["path_terms"] or not all(isinstance(v, str) and v for v in signals["path_terms"])
                            or not isinstance(signals.get("patterns"), dict) or not signals["patterns"]
                            or not all(isinstance(v, str) and v for v in signals["patterns"].values())
                            or not isinstance(signals.get("observation"), str) or not signals["observation"]):
                        raise CatalogError(f"{path}: {check['id']} 的 go_signals 缺少路径、匹配模式或说明。")
                    if ("partial" in signals or "hint" in signals) and (
                            not isinstance(signals.get("partial"), str) or not isinstance(signals.get("hint"), str)
                            or signals["hint"] not in signals["patterns"]):
                        raise CatalogError(f"{path}: {check['id']} 的部分证据提示未绑定有效模式。")
                    try:
                        for pattern in signals["patterns"].values():
                            re.compile(pattern, re.I)
                    except re.error as error:
                        raise CatalogError(f"{path}: {check['id']} 的 Go 证据模式非法。") from error
                metadata_match = evidence.get("metadata_if_present", {})
                if (not isinstance(metadata_match, dict)
                        or not all(isinstance(key, str) and isinstance(value, str)
                                   for key, value in metadata_match.items())):
                    raise CatalogError(
                        f"{path}: {check['id']}/{criterion['id']} 的 metadata_if_present 必须是字符串映射。"
                    )
            if criterion.get("assessment_scope", "repository") not in {"repository", "supplementary"}:
                raise CatalogError(f"{path}: {check['id']}/{criterion['id']} 的 assessment_scope 非法。")
            if "conditional" in criterion and not isinstance(criterion["conditional"], bool):
                raise CatalogError(f"{path}: {check['id']}/{criterion['id']} 的 conditional 必须是布尔值。")
            conclusive = criterion.get("conclusive_statuses", ["passed", "failed"])
            if not isinstance(conclusive, list) or not set(conclusive) <= {"passed", "failed"}:
                raise CatalogError(
                    f"{path}: {check['id']}/{criterion['id']} 的 conclusive_statuses 非法。"
                )
        if not isinstance(check.get("weight"), int) or check["weight"] <= 0:
            raise CatalogError(f"{path}: {check['id']} 的 weight 必须是正整数。")
        if check.get("detection_method") not in {"S", "D", "S/D", "unspecified"}:
            raise CatalogError(f"{path}: {check['id']} 的 detection_method 非法。")
        if check.get("assessment_scope", "repository") not in {"repository", "supplementary"}:
            raise CatalogError(f"{path}: {check['id']} 的 assessment_scope 非法。")
        if "required" in check and not isinstance(check["required"], bool):
            raise CatalogError(f"{path}: {check['id']} 的 required 必须是布尔值。")
    target_level = data.get("target_level")
    if target_level not in implemented_levels:
        raise CatalogError(f"{path}: target_level 必须是已实现等级。")
    if not any(check["level"] == target_level for check in data["checks"]):
        raise CatalogError(f"{path}: target_level {target_level} 没有检查项。")
    return data


def load_effective_catalog(project_root: Path, repo: Path,
                           assessment: str = "maturity") -> dict[str, Any]:
    """按业务仓库 profile 覆盖中央目录；不存在 profile 时完整继承中央目录。"""
    central = load_catalog(project_root, assessment)
    profile_path = maturity_profile_path(repo, assessment)
    effective = copy.deepcopy(central)
    effective["resolution"] = {
        "catalog": {
            "source": "central",
            "path": str(catalog_path(project_root, assessment).relative_to(project_root)),
        },
        "profile": None,
    }
    if assessment == "base":
        effective["resolution"]["catalog"].update({
            "assessment": copy.deepcopy(central["assessment"]),
            "sha256": hashlib.sha256(catalog_path(project_root, assessment).read_bytes()).hexdigest(),
        })
    for check in effective["checks"]:
        check["configuration_source"] = "central"
        for criterion in check["criteria"]:
            criterion["configuration_source"] = "central"
    if not profile_path.is_file():
        return effective

    profile = _load_yaml_mapping(profile_path, "仓库成熟度 profile")
    try:
        import jsonschema
        schema = json.loads(
            (project_root / "schemas" / "repository-maturity-profile.schema.json").read_text(encoding="utf-8")
        )
        errors = sorted(
            jsonschema.Draft202012Validator(schema).iter_errors(profile),
            key=lambda error: list(error.absolute_path),
        )
    except (OSError, json.JSONDecodeError) as error:
        raise CatalogError(f"仓库成熟度 profile Schema 无法加载：{error}") from error
    if errors:
        error = errors[0]
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        raise CatalogError(f"{profile_path}: {location}: {error.message}")
    allowed = {"schema_version", "profile_id", "catalog", "selection", "checks"}
    extra = set(profile) - allowed
    if extra:
        raise CatalogError(f"{profile_path}: 不支持字段：{', '.join(sorted(extra))}")
    if profile.get("schema_version") != 1:
        raise CatalogError(f"{profile_path}: schema_version 必须为 1。")
    if not isinstance(profile.get("profile_id"), str) or not profile["profile_id"].strip():
        raise CatalogError(f"{profile_path}: profile_id 必须是非空字符串。")
    selection = profile.get("selection", {"strategy": "inherit"})
    if not isinstance(selection, dict) or set(selection) - {"strategy"}:
        raise CatalogError(f"{profile_path}: selection 只允许 strategy。")
    strategy = selection.get("strategy", "inherit")
    if strategy not in {"inherit", "explicit"}:
        raise CatalogError(f"{profile_path}: selection.strategy 只允许 inherit 或 explicit。")
    overrides = profile.get("checks", [])
    if not isinstance(overrides, list):
        raise CatalogError(f"{profile_path}: checks 必须是数组。")

    central_by_id = {item["id"]: item for item in effective["checks"]}
    seen_checks: set[str] = set()
    for override in overrides:
        if not isinstance(override, dict):
            raise CatalogError(f"{profile_path}: checks 中每项必须是对象。")
        extra = set(override) - {"id", "description", "skip", "criteria", "evidence_sources"}
        if extra:
            raise CatalogError(f"{profile_path}: 检查项不支持字段：{', '.join(sorted(extra))}")
        check_id = override.get("id")
        if not isinstance(check_id, str) or check_id not in central_by_id:
            raise CatalogError(f"{profile_path}: 未知检查 ID：{check_id}")
        if check_id in seen_checks:
            raise CatalogError(f"{profile_path}: 检查 ID 重复：{check_id}")
        seen_checks.add(check_id)
        if "skip" in override and not isinstance(override["skip"], bool):
            raise CatalogError(f"{profile_path}: {check_id} 的 skip 必须是布尔值。")
        check = central_by_id[check_id]
        check["skip"] = override.get("skip", False)
        check["configuration_source"] = "repository"
        for criterion in check["criteria"]:
            criterion["skip"] = False
            criterion["configuration_source"] = "repository"
            if "evidence_sources" in override and _supports_document_sources(criterion):
                _set_document_sources(criterion, override["evidence_sources"], profile_path)
        criteria = override.get("criteria", [])
        if not isinstance(criteria, list):
            raise CatalogError(f"{profile_path}: {check_id}.criteria 必须是数组。")
        criteria_by_id = {item["id"]: item for item in check["criteria"]}
        seen_criteria: set[str] = set()
        for criterion_override in criteria:
            if not isinstance(criterion_override, dict):
                raise CatalogError(f"{profile_path}: {check_id}.criteria 中每项必须是对象。")
            extra = set(criterion_override) - {"id", "skip", "evidence_sources", "applicability", "retention_policy"}
            if extra:
                raise CatalogError(
                    f"{profile_path}: {check_id} 的检查细则不支持字段：{', '.join(sorted(extra))}"
                )
            criterion_id = criterion_override.get("id")
            if not isinstance(criterion_id, str) or criterion_id not in criteria_by_id:
                raise CatalogError(f"{profile_path}: 未知检查细则 ID：{check_id}/{criterion_id}")
            if criterion_id in seen_criteria:
                raise CatalogError(f"{profile_path}: 检查细则 ID 重复：{check_id}/{criterion_id}")
            seen_criteria.add(criterion_id)
            if "skip" in criterion_override and not isinstance(criterion_override["skip"], bool):
                raise CatalogError(f"{profile_path}: {check_id}/{criterion_id} 的 skip 必须是布尔值。")
            criterion = criteria_by_id[criterion_id]
            for key in ("applicability", "retention_policy"):
                if key in criterion_override:
                    if not criterion.get("conditional"):
                        raise CatalogError(f"{profile_path}: {check_id}/{criterion_id} 不支持 {key}。")
                    criterion[key] = copy.deepcopy(criterion_override[key])
            criterion["skip"] = criterion_override.get("skip", False)
            criterion["configuration_source"] = "repository"
            if "evidence_sources" in criterion_override:
                _set_document_sources(criterion, criterion_override["evidence_sources"], profile_path)
        if "evidence_sources" in override and not any(
            _supports_document_sources(item) for item in check["criteria"]
        ):
            raise CatalogError(f"{profile_path}: {check_id} 没有支持文档证据来源的细则。")

    if strategy == "explicit":
        for check in effective["checks"]:
            if check["id"] not in seen_checks:
                check["skip"] = True
                check["configuration_source"] = "repository"
    effective["resolution"]["profile"] = {
        "source": "repository",
        "path": str(profile_path.relative_to(repo)),
        "id": profile["profile_id"],
        "strategy": strategy,
    }
    return effective


def _supports_document_sources(criterion: dict[str, Any]) -> bool:
    """支持改变文档来源的 detector；执行类 detector 不可用说明文档替代。"""
    return (
        criterion.get("detector") in {"repository-evidence", "deferred"}
        and criterion.get("evidence", {}).get("document") is True
    ) or criterion.get("detector") in {
        "L2-TEST-EXEC-001-C1", "L2-DESIGN-API-001-C1", "L2-OPS-OBS-001-C1",
        "L2-RELEASE-GRAY-003-C1", "L2-RELEASE-GRAY-003-C2", "L2-RELEASE-GRAY-003-C3",
        "L2-RELEASE-GRAY-003-C4", "L2-RELEASE-GRAY-003-C5",
        "L2-DESIGN-RULES-001-C1", "L2-DESIGN-RULES-001-C2", "L2-DESIGN-RULES-001-C3",
    }


def _set_document_sources(criterion: dict[str, Any], sources: list[dict], profile_path: Path) -> None:
    if not _supports_document_sources(criterion):
        raise CatalogError(f"{profile_path}: {criterion['id']} 的 detector 不支持文档证据来源。")
    if any(not shared_knowledge.valid_path(path)
           for source in sources for path in source.get("documents", [])):
        raise CatalogError(f"{profile_path}: evidence_sources 包含不合法的 Markdown 相对路径。")
    criterion["evidence_sources"] = copy.deepcopy(sources)


def load_maintenance_catalog(project_root: Path) -> dict[str, Any]:
    """加载 fix/init 的内部维护规则；这些规则不属于成熟度 Checklist。"""
    skill_root = distribution.SKILL if project_root.resolve() == distribution.ROOT else project_root / "skills" / "agent-friendly-repo"
    path = skill_root / "references" / "maintenance-rules-v0.1.yaml"
    try:
        import yaml
        maintenance = yaml.safe_load(read_text(path))
    except Exception as error:
        raise CatalogError(f"{path}: 内部维护规则无法加载：{error}") from error
    if not isinstance(maintenance, dict) or not isinstance(maintenance.get("rules"), list):
        raise CatalogError(f"{path}: 内部维护规则结构非法。")
    catalog = load_catalog(project_root)
    return {
        **catalog,
        **{key: value for key, value in maintenance.items()
           if key not in {"schema_version", "levels", "rules"}},
        "implementation_levels": maintenance["levels"],
        "implementation_checks": maintenance["rules"],
    }


def level_modes(catalog: dict[str, Any]) -> dict[str, str]:
    if catalog.get("implementation_levels"):
        return {level["id"]: level["mode"] for level in catalog["implementation_levels"]}
    return {"L2": "standard"}


def checks_for_mode(catalog: dict[str, Any], mode: str) -> list[dict[str, Any]]:
    if catalog.get("implementation_checks"):
        modes = level_modes(catalog)
        return [
            check for check in catalog["implementation_checks"]
            if MODE_RANK.get(modes.get(check["level"], "deep"), 2) <= MODE_RANK[mode]
        ]
    # L2 检查集独立于 fix 的 fast/standard/deep 写入模式；所有模式评估同一套通过线。
    return list(catalog["checks"])


# --- 仓库配置 ---------------------------------------------------------------

def load_config(repo: Path) -> dict[str, Any]:
    """读取 .agent-friendly/config.yaml；缺失时返回空配置。"""
    path = repo / ".agent-friendly" / "config.yaml"
    if not path.is_file():
        return {}
    try:
        import yaml
        data = yaml.safe_load(read_text(path))
    except Exception:  # noqa: BLE001 - 配置损坏不应让扫描崩溃
        return {}
    return data if isinstance(data, dict) else {}


def disabled_checks(config: dict, graph: dict | None = None, manifest: dict | None = None) -> dict:
    """豁免只能引用经过对象校验、且由 Manifest 授权角色批准的 Waiver。"""
    from datetime import date
    graph, manifest = graph or {}, manifest or {}
    if any(i.get("severity") == "error" for i in graph.get("issues", [])):
        return {}
    approvers = manifest.get("waiver_approvers", [])
    result = {}
    for request in config.get("disabled_checks", []) or []:
        if not isinstance(request, dict):
            continue
        entry = graph.get("waivers", {}).get(request.get("waiver"), {})
        waiver = entry.get("data", {})
        if not waiver or waiver.get("approved_by") not in approvers:
            continue
        if request.get("id") not in waiver.get("checks", []) or "." not in waiver.get("scope", []):
            continue
        try:
            if date.fromisoformat(str(waiver.get("expires_at"))) < date.today():
                continue
        except ValueError:
            continue
        result[request["id"]] = {**waiver, "expires_on": waiver["expires_at"]}
    return result


# --- 求值上下文 -------------------------------------------------------------

@dataclass
class RepoContext:
    repo: Path
    mode: str
    _go_documentation: dict[tuple[str, ...], set[str]] | None = field(default=None, init=False)
    _go_documentation_issues: list[dict[str, str]] = field(default_factory=list, init=False)
    _shell_documentation: dict[tuple[str, ...], set[str]] | None = field(default=None, init=False)
    _build_entrypoints: tuple[list[dict[str, Any]], dict[str, Any]] | None = field(default=None, init=False)
    _pnpm_lock: dict[str, CheckResult] | None = field(default=None, init=False)
    config: dict[str, Any] = field(default_factory=dict)
    manifest: dict[str, Any] | None = None
    manifest_relative: str | None = None
    graph_provider: Callable[[], dict[str, Any]] | None = None
    execute: bool = True
    execution_result: dict | None = None
    catalog: dict[str, Any] = field(default_factory=dict)
    #: 显式开启的可选检查组（检查目录里的 opt_in），未开启的组报 skipped 并给出开启建议。
    opt_in: frozenset[str] = frozenset()
    check_runs: list[dict[str, Any]] = field(default_factory=list)
    _commands: dict[str, dict[str, Any]] | None = None
    _graph: dict[str, Any] | None = None
    _tracked: list[str] | None = None
    review: dict | None = field(default=None, init=False)
    _hosting_platform: dict[str, Any] | None = None
    _source_cache: dict = field(default_factory=dict)
    _source_documents: dict[str, dict] = field(default_factory=dict)
    _evidence_sources: list[dict] | None = None
    _environment_discovery: tuple | None = None
    _decision_documents: dict[Path, str] = field(default_factory=dict)
    _decision_records: tuple[list[dict[str, Any]], list[str]] | None = None
    _routed: list[str] | None = None
    _node_projects: dict[str, dict] | None = None
    _emo_entries: list[dict] | None = None

    def node_projects(self) -> dict[str, dict]:
        if self._node_projects is None:
            self._node_projects = commands_detect.node_projects(self.repo)
        return self._node_projects

    def document_candidates(self, patterns: Iterable[str], *, environment: bool = False) -> tuple[list[str], dict[str, str]]:
        """已配置细则只读取指定来源；未配置时仅按默认路径发现本仓库文档。"""
        patterns = tuple(patterns)
        if self._evidence_sources is None:
            if environment:
                if self._environment_discovery is None:
                    self._environment_discovery = shared_knowledge.discover_environment(
                        self.repo, self.tracked_files(), self.document_text,
                        commands_detect.local_file, self._source_cache,
                    )
                documents, errors, _ = self._environment_discovery
                self._source_documents.update({
                    key: value for key, value in documents.items() if key.startswith("codebase://")
                })
                return sorted(documents), errors
            matched = {
                relative for relative in self.tracked_files()
                if any(fnmatch.fnmatch(relative, pattern)
                       or ("/**/" in pattern and fnmatch.fnmatch(
                           relative, pattern.replace("/**/", "/")))
                       for pattern in patterns)
            }
            if matched & {"AGENTS.md", "README.md"}:
                matched.update(_routed_documents(self))
            return sorted(matched), {}
        remote = [source for source in self._evidence_sources if "repository" in source or "url" in source]
        documents, errors = shared_knowledge.load(remote, self._source_cache) if remote else ({}, {})
        self._source_documents.update(documents)
        local = [path for source in self._evidence_sources if "repository" not in source and "url" not in source
                 for path in source["documents"]]
        return sorted(set(local) | set(documents)), errors

    def document_text(self, path: str) -> str:
        if path in self._source_documents:
            return self._source_documents[path]["content"]
        return read_text(self.repo / path) if commands_detect.local_file(self.repo, path) else ""

    @property
    def detected(self) -> dict[str, dict[str, Any]]:
        if self._commands is None:
            self._commands = commands_detect.detect_commands(self.repo)
        return self._commands

    def effective_commands(self) -> dict[str, dict[str, Any]]:
        """Manifest 已声明的命令优先；未声明的用推断结果补位。"""
        declared = (self.manifest or {}).get("commands", {})
        declared = declared if isinstance(declared, dict) else {}
        result: dict[str, dict[str, Any]] = {}
        for name in commands_detect.STANDARD_COMMANDS:
            entry = declared.get(name)
            # 人工声明“不适用”是事实来源，不能被推断出的候选命令顶替。
            if isinstance(entry, dict) and (entry.get("argv") or declared_not_applicable(entry)):
                result[name] = {**entry, "origin": "manifest"}
            else:
                result[name] = {**self.detected[name], "origin": "detected"}
        return result

    def graph(self) -> dict[str, Any]:
        if self._graph is None:
            self._graph = self.graph_provider() if self.graph_provider else {}
        return self._graph

    def tracked_files(self) -> list[str]:
        """仓库自身的文件视图，跳过 .venv、node_modules 等依赖与缓存目录。"""
        if self._tracked is None:
            self._tracked = commands_detect.repo_files(self.repo)
        return self._tracked

    def files_changed(self) -> None:
        """本上下文之后又写了文件：丢弃文件清单缓存，后续复核与派生内容按磁盘现状重取。"""
        self._tracked = None
        self._environment_discovery = None
        self._go_documentation = None
        self._go_documentation_issues = []
        self._shell_documentation = None
        self._build_entrypoints = None
        self._pnpm_lock = None

        self._routed = None
        self._node_projects = None
        self._emo_entries = None


@dataclass
class CheckResult:
    status: str
    observation: str
    paths: list[str] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)


DETECTORS: dict[str, Callable[[RepoContext], CheckResult]] = {}


def detector(check_id: str) -> Callable[[Callable[[RepoContext], CheckResult]], Callable[[RepoContext], CheckResult]]:
    def register(function: Callable[[RepoContext], CheckResult]) -> Callable[[RepoContext], CheckResult]:
        DETECTORS[check_id] = function
        return function
    return register


def ok(observation: str, paths: list[str] | None = None, **detail: Any) -> CheckResult:
    return CheckResult("passed", observation, paths or [], detail)


def bad(observation: str, paths: list[str] | None = None, **detail: Any) -> CheckResult:
    return CheckResult("failed", observation, paths or [], detail)


@detector("deferred")
def _deferred_detector(_ctx: RepoContext) -> CheckResult:
    """Explicit policy detector for checklist criteria marked temporarily deferred."""
    return CheckResult("todo", "Checklist 将该细则标记为暂不检测。")


# --- L0 可导航 --------------------------------------------------------------

@detector("CHK-ENTRY-001")
def _readme(ctx: RepoContext) -> CheckResult:
    for name in ("README.md", "README.rst", "README.txt", "README"):
        if (ctx.repo / name).is_file():
            return ok(f"存在 {name}。", [name])
    return bad("没有找到 README。", ["README.md"])


_STRUCTURE_HEADING = re.compile(
    r"(?:项目|仓库|代码|目录|工程|模块).*(?:结构|布局|导航|地图)"
    r"|(?:project|repository|codebase|directory|module).*(?:structure|layout|map|navigation)"
    r"|^(?:structure|layout|repository map)$",
    re.IGNORECASE,
)


def _markdown_sections(content: str) -> list[tuple[str, str]]:
    headings: list[tuple[int, int, str]] = []
    lines = content.splitlines()
    for index, line in enumerate(lines):
        markdown = re.match(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$", line)
        if markdown:
            headings.append((index, len(markdown.group(1)), markdown.group(2).strip()))
            continue
        if index + 1 < len(lines) and re.match(r"^\s*(?:=+|-+)\s*$", lines[index + 1]):
            headings.append((index, 1 if "=" in lines[index + 1] else 2, line.strip()))
    sections: list[tuple[str, str]] = []
    for position, (start, level, title) in enumerate(headings):
        end = len(lines)
        for candidate, candidate_level, _ in headings[position + 1:]:
            if candidate_level <= level:
                end = candidate
                break
        sections.append((title, "\n".join(lines[start + 1:end])))
    return sections


def _structure_paths(content: str) -> list[str]:
    candidates = re.findall(r"`([^`\n]+)`", content)
    candidates += re.findall(r"\]\((?!https?://|mailto:|#)([^)\s]+)\)", content)
    candidates += re.findall(r"(?m)^\s*(?:[|+`'\-]*\s*)?(?:[├└│]──\s*)?([A-Za-z0-9_.-]+/)\s*(?:[|#].*)?$", content)
    return sorted({
        value.strip().lstrip("./")
        for value in candidates
        if "/" in value and not any(char.isspace() for char in value.strip())
    })


@detector("CHK-ENTRY-011")
def _readme_structure(ctx: RepoContext) -> CheckResult:
    for name in ("README.md", "README.rst", "README.txt", "README"):
        path = ctx.repo / name
        if not path.is_file():
            continue
        matching = [(title, _structure_paths(body)) for title, body in _markdown_sections(read_text(path))
                    if _STRUCTURE_HEADING.search(title)]
        entries = sorted({entry for _, paths in matching for entry in paths})
        if len(entries) >= 2:
            return ok(f"{name} 的仓库结构章节列出 {len(entries)} 个目录路径。",
                      [name], headings=[title for title, _ in matching], entries=entries)
        if matching:
            return bad(f"{name} 有仓库结构章节，但可解析的目录路径少于 2 个。",
                       [name], headings=[title for title, _ in matching], entries=entries)
        return bad(f"{name} 缺少明确的仓库结构章节。", [name])
    return bad("没有找到 README，无法确认仓库结构说明。", ["README.md"])


@detector("CHK-ENTRY-002")
def _agents(ctx: RepoContext) -> CheckResult:
    if (ctx.repo / "AGENTS.md").is_file():
        return ok("存在 AGENTS.md。", ["AGENTS.md"])
    if (ctx.repo / "CLAUDE.md").is_file():
        return bad("只有 CLAUDE.md，缺少工具中立的 AGENTS.md。", ["AGENTS.md"], related="CLAUDE.md")
    return bad("没有 Agent 短入口。", ["AGENTS.md"])


@detector("CHK-ENTRY-003")
def _agents_commands(ctx: RepoContext) -> CheckResult:
    content = read_text(ctx.repo / "AGENTS.md")
    bound = {name: entry for name, entry in ctx.effective_commands().items() if entry.get("argv")}
    if not bound:
        return CheckResult("unknown", "仓库没有可绑定的标准命令，需先确认命令来源。", ["AGENTS.md"])
    items = agents_content.commands(content, bound)
    missing = [i["expected"] for i in items if i["state"] == "missing"]
    return CheckResult("failed" if missing else "passed",
        "缺少命令：" + "、".join(missing) if missing else "已逐项声明全部已绑定命令；不证明执行成功。",
        ["AGENTS.md"], {"content_items": items, "limitations": agents_content.LIMITS})


def _content_check(ctx, check_id):
    target = change_log.resolve(ctx.repo, ctx.manifest) if check_id == "CHK-ENTRY-006" else None
    items = agents_content.aspects(read_text(ctx.repo / "AGENTS.md"), check_id,
                                   ctx.manifest_relative or "", target, ctx.repo)
    missing = [i["label"] for i in items if i["state"] == "missing"]
    paths = ["AGENTS.md"]
    if target:
        paths.append(target["path"])
        if not (ctx.repo / target["path"]).exists():
            missing.append("实际变更记录入口不存在")
    return CheckResult("failed" if missing else "passed",
        "缺少或无法确认：" + "、".join(missing) if missing else "内容要素已覆盖（明确措辞匹配，不证明语义完整）。",
        paths, {"content_items": items, "limitations": agents_content.LIMITS})


@detector("CHK-ENTRY-006")
def _change_log_convention(ctx: RepoContext) -> CheckResult:
    return _content_check(ctx, "CHK-ENTRY-006")


@detector("CHK-ENTRY-004")
def _agents_boundaries(ctx: RepoContext) -> CheckResult:
    return _content_check(ctx, "CHK-ENTRY-004")


@detector("CHK-ENTRY-007")
def _agents_guidance(ctx: RepoContext) -> CheckResult:
    return _content_check(ctx, "CHK-ENTRY-007")


@detector("CHK-ENTRY-008")
def _agents_facts(ctx: RepoContext) -> CheckResult:
    findings: list[dict[str, Any]] = []
    unchecked: list[dict[str, Any]] = []
    checked = [name for name in agents_content.entry_rules()["fact_files"] if (ctx.repo / name).is_file()]
    for name in checked:
        found, skipped = agents_content.facts(read_text(ctx.repo / name), ctx.repo, name)
        findings += [{**item, "file": name} for item in found]
        unchecked += [{**item, "file": name} for item in skipped]
    summary = "；".join(f"{i['file']}:{i['line']} {i['value']}：{i['hint']}" for i in findings)
    return CheckResult("failed" if findings else "passed", summary or
        f"{'、'.join(checked) or '入口文件'} 未发现可静态确认的失效链接或简单命令；复杂命令与自然语言冲突未作证明。",
        sorted({i["file"] for i in findings}) or checked or ["AGENTS.md"],
        {"findings": findings, "unchecked": unchecked, "limitations": agents_content.LIMITS})



@detector("CHK-ENTRY-010")
def _entry_budget(ctx: RepoContext) -> CheckResult:
    budget = agents_content.entry_rules()["context_budget"]
    sizes = {name: (len(read_text(ctx.repo / name).splitlines()), (ctx.repo / name).stat().st_size)
             for name in budget["files"] if (ctx.repo / name).is_file()}
    if not sizes:
        return CheckResult("not_applicable", "没有宿主自动加载的 Agent 入口文件。")
    limit = f"{budget['max_lines']} 行 / {budget['max_bytes']} 字节"
    over = [name for name, (lines, size) in sizes.items() if lines > budget["max_lines"] or size > budget["max_bytes"]]
    described = "；".join(f"{name} {lines} 行 / {size} 字节" for name, (lines, size) in sizes.items())
    detail = {"sizes": {name: {"lines": lines, "bytes": size} for name, (lines, size) in sizes.items()},
              "budget": {"max_lines": budget["max_lines"], "max_bytes": budget["max_bytes"]}}
    if over:
        return bad(f"{described}，超出入口预算（{limit}）：正文移入正本后改为链接。", over, **detail)
    return ok(f"{described}，在入口预算（{limit}）以内。", list(sizes), **detail)


@detector("CHK-NAV-001")
def _manifest(ctx: RepoContext) -> CheckResult:
    if ctx.manifest is not None:
        return ok(f"存在 Manifest：{ctx.manifest_relative}。", [ctx.manifest_relative or ""])
    if ctx.manifest_relative:
        # 文件在、只是加载失败：报"缺少"会诱导再建一份，而加载顺序固定先读这一份。
        return bad(f"{ctx.manifest_relative} 存在但不符合 Schema 或无法解析，不能作为入口清单。",
                   [ctx.manifest_relative], hint_action="运行 verify 查看具体问题，修正后重跑")
    return bad("缺少仓库入口清单。", ["engineering/manifest.yaml"])


@detector("CHK-NAV-004")
def _status_snapshot(ctx: RepoContext) -> CheckResult:
    """待办必须存在且指纹与当前扫描一致——过期快照比没有快照更危险；AGENTS.md 只放指向它的稳定段落。"""
    import fixers
    root = ".agent-friendly" if commands_detect.is_directory_occupied(ctx.repo / "engineering") else "engineering"
    todo = ctx.repo / root / "TODO.md"
    agents = ctx.repo / "AGENTS.md"
    if not todo.is_file():
        return bad("缺少接入待办清单。", [f"{root}/TODO.md"])
    recorded = re.search(r"结果指纹：`(sha256:[0-9a-f]+)`", read_text(todo))
    if not recorded:
        return bad("待办清单没有结果指纹，无法判断是否过期。", [f"{root}/TODO.md"])
    # 不同模式的检查范围、命令执行与扫描上限不同，指纹天然不同；跨模式比对只会永远报过期。
    mode = re.search(r"扫描模式：`(\w+)`", read_text(todo))
    if mode and mode.group(1) != ctx.mode:
        return CheckResult("skipped", f"快照按 {mode.group(1)} 模式生成，本次为 {ctx.mode} 模式，不比对指纹；"
                           f"用 {mode.group(1)} 模式复核，或运行 fix --mode {ctx.mode} 刷新快照。", [f"{root}/TODO.md"])
    if agents.is_file():
        try:
            sections = anchors.blocks(read_text(agents), "CHK-NAV-004")
        except anchors.AnchorError:
            sections = []
        if not sections:
            return bad("AGENTS.md 缺少指向接入待办的状态段落。", ["AGENTS.md"])
        volatile = [p for p in agents_content.entry_rules()["volatile_patterns"] if re.search(p, sections[0].body)]
        if volatile:
            return bad("AGENTS.md 状态段仍内嵌 revision、指纹或计数，每次 fix 都会改写且提交即过期。",
                       ["AGENTS.md"], hint_action="重新运行 fix，把状态段收敛为指向待办清单的稳定段落", volatile=volatile)
    # 指纹覆盖当前模式下的全部检查；scan_digest 内部排除本检查自身，避免自指循环。
    current = fixers.scan_digest({item["id"]: item for item in _SNAPSHOT_RESULTS.get(id(ctx), [])}, ctx.mode)
    if recorded.group(1) != current:
        return bad(f"待办清单已过期（记录 {recorded.group(1)[:20]}…，当前 {current[:20]}…）。",
                   [f"{root}/TODO.md"], hint_action="重新运行 fix 刷新快照")
    return ok("待办清单存在且与当前扫描一致；AGENTS.md 只指向待办，不复制状态。", [f"{root}/TODO.md", "AGENTS.md"])


#: evaluate() 会把本轮其余检查结果放这里，供快照检查比对指纹。
_SNAPSHOT_RESULTS: dict[int, list[dict[str, Any]]] = {}


@detector("CHK-NAV-003")
def _engineering_layout(ctx: RepoContext) -> CheckResult:
    """只要求一份布局说明。

    不检查对象目录是否存在：git 不跟踪空目录，预建也留不下来，
    目录应当在第一个真实对象落地时自然出现。
    """
    navigation = (ctx.manifest or {}).get("navigation", {})
    if navigation.get("overview"):
        import object_store
        try:
            path = object_store.inside(ctx.repo, navigation["overview"])
        except ValueError as error:
            return bad(str(error))
        if path.is_file() and read_text(path).strip():
            return ok("Manifest 已映射人工维护的等价导航入口。", [navigation["overview"]])
        return bad("Manifest 导航入口缺失或为空。", [navigation["overview"]])
    root = ".agent-friendly" if commands_detect.is_directory_occupied(ctx.repo / "engineering") else "engineering"
    overview = ctx.repo / root / "README.md"
    if not overview.is_file():
        return bad(f"缺少 {root}/README.md 目录树与职责说明。", [f"{root}/README.md"])
    if "ID" not in read_text(overview):
        return bad(f"{root}/README.md 缺少 ID 规则说明。", [f"{root}/README.md"])
    if not anchors.has_begin(read_text(ctx.repo / "README.md"), "REPO-TREE"):
        return bad("根 README.md 缺少整仓目录结构说明。", ["README.md"],
                   hint_action="运行 fix 写入；那是人和 Agent 第一个打开的文件")
    # 派生文档会随 Manifest 变化而过期。过期的架构图会把 Agent 导向不存在的模块，
    # 所以必须能被检出，而不是等下次有人想起来重跑 fix。
    stale = _stale_derived_docs(ctx, root)
    if stale:
        return bad(f"派生文档已过期：{'、'.join(stale)}。", stale,
                   hint_action="重新运行 fix 刷新；锚点外的人工内容不会丢，锚点内的人工修改会被拒绝覆盖并报为人工处置")
    return ok(f"{root}/README.md 已说明目录布局、职责和 ID 规则，派生文档为最新。",
              [f"{root}/README.md"])


def _stale_derived_docs(ctx: RepoContext, root: str) -> list[str]:
    """比对派生文档的锚点内容与当前应生成的内容。

    比较前去掉 begin 标记里的摘要：摘要是写入元数据，旧格式仓库升级 Kit 后正文相同就是最新。
    """
    import fixers
    same = lambda actual, expected: anchors.strip_digests(actual) == anchors.strip_digests(expected)  # noqa: E731
    context = fixers.FixContext(repo=ctx.repo, mode=ctx.mode, ctx=ctx, results={},
                                template_root=fixers.Path(__file__).resolve().parents[1] / "assets" / "repo-template")
    stale: list[str] = []
    try:
        expected_arch = fixers.architecture_document(context)
        if not same(read_text(ctx.repo / "docs/architecture/overview.md"), expected_arch):
            stale.append("docs/architecture/overview.md")
        # 与 fix 共用同一份定义：没有工具锚点且可能含人工内容的文件不归工具管，不报过期。
        for relative, anchor, body, legacy in fixers.derived_pages(context):
            path = ctx.repo / relative
            if relative == "docs/architecture/README.md" and not path.is_file():
                continue
            expected = fixers.derived_page(context, relative, anchor, body, legacy)
            if expected is not None and not same(read_text(path), expected):
                stale.append(relative)
        readme = ctx.repo / "README.md"
        if readme.is_file():
            expected = fixers.upsert_anchor(read_text(readme), "REPO-TREE", fixers.repo_structure_body(context))
            if not same(read_text(readme), expected):
                stale.append("README.md")
    except Exception:  # noqa: BLE001 - 比对失败不应让整体扫描崩溃
        return []
    return stale


def declared_not_applicable(entry: dict[str, Any]) -> bool:
    return not entry.get("argv") and str(entry.get("source") or "").startswith("not-applicable")


def _command_check(ctx: RepoContext, name: str) -> CheckResult:
    entry = ctx.effective_commands()[name]
    if entry.get("origin") == "manifest" and declared_not_applicable(entry):
        return CheckResult("not_applicable", f"Manifest 已声明 {name} 不适用（{entry['source']}）。",
                           [ctx.manifest_relative or ""])
    if not entry.get("argv"):
        return bad(f"{name} 命令未绑定，且未能从仓库推断出候选。", [ctx.manifest_relative or "engineering/manifest.yaml"])
    rendered = " ".join(entry["argv"])
    if entry.get("origin") == "manifest":
        return ok(f"{name} 已在 Manifest 绑定：{rendered}。", [ctx.manifest_relative or ""])
    return bad(
        f"{name} 未在 Manifest 声明；已从 {entry['source']} 推断出候选：{rendered}。",
        [ctx.manifest_relative or "engineering/manifest.yaml"],
        suggested_argv=entry["argv"], suggested_source=entry["source"],
    )


@detector("CHK-CMD-001")
def _verify_command(ctx: RepoContext) -> CheckResult:
    return _command_check(ctx, "verify")


@detector("CHK-CMD-002")
def _test_command(ctx: RepoContext) -> CheckResult:
    return _command_check(ctx, "test")


@detector("CHK-OWNER-001")
def _owner(ctx: RepoContext) -> CheckResult:
    repository = (ctx.manifest or {}).get("repository") or {}
    if (commands_detect.detect_hosting_platform(ctx.repo) == "codebase"
            and ownership.has_codebase_owners(ctx.repo)):
        document = ownership.parse_codebase_owners(ctx.repo)
        if document.problems:
            return CheckResult("unknown", f"OWNERS 含 {len(document.problems)} 条无法可靠解析的规则。",
                               [document.path or ownership.CODEBASE_OWNERS_PATH],
                               {"problems": list(document.problems)})
        # 仓库 Owner 是确定性结论，不能复用通用探测的 20,000 文件上限后误报 failed。
        files = commands_detect.repo_files(ctx.repo, limit=None)
        matched_rules, matched_files = ownership.codebase_coverage(document, files)
        if matched_rules:
            return ok(f"OWNERS 的 {len(matched_rules)} 条有效批准规则实际覆盖 "
                      f"{len(matched_files)} 个仓库文件。", [document.path or "OWNERS"])
        return bad("OWNERS 没有实际命中仓库文件的有效批准规则。",
                   [document.path or ownership.CODEBASE_OWNERS_PATH])
    if ownership.resolved_owner(repository):
        return ok(f"Manifest 声明仓库 Owner：{repository['owner']}。", [ctx.manifest_relative or ""])
    document = ownership.parse_codeowners(ctx.repo)
    if document.rules:
        return ok(f"{document.path} 声明了 {len(document.rules)} 条归属规则。",
                  [document.path or "CODEOWNERS"])
    return bad("仓库 Owner 无法解析。", [ctx.manifest_relative or "engineering/manifest.yaml", "CODEOWNERS"])


@detector("CHK-OWNER-003")
def _module_owners(ctx: RepoContext) -> CheckResult:
    if not ownership.is_monorepo(ctx.manifest):
        return CheckResult("not_applicable", "当前仓库未识别为 monorepo，不要求模块目录 OWNER。")
    modules = (ctx.manifest or {}).get("modules") or []
    if not isinstance(modules, list) or not modules:
        return CheckResult("not_applicable", "Manifest 尚未声明模块；模块结构由 CHK-NAV-002 检查。")
    documents = [ownership.parse_module_owner(ctx.repo, module) for module in modules]
    unresolved = [{"id": document.module_id, "path": document.path,
                   "problems": list(document.problems)}
                  for document in documents if document.problems or not document.owners]
    if unresolved:
        ids = ", ".join(item["id"] for item in unresolved[:5])
        suffix = "…" if len(unresolved) > 5 else ""
        paths = [item["path"] for item in unresolved if item["path"]]
        return bad(f"存在 {len(unresolved)} 个缺少有效 OWNER 的模块：{ids}{suffix}。",
                   paths or [ctx.manifest_relative or "engineering/manifest.yaml"],
                   unresolved_modules=unresolved)
    return ok(f"monorepo 的 {len(modules)} 个模块目录均有有效 OWNER。",
              [document.path for document in documents if document.path])


# --- L1 可验证 --------------------------------------------------------------

@detector("CHK-CMD-003")
def _lint_command(ctx: RepoContext) -> CheckResult:
    return _command_check(ctx, "lint")


@detector("CHK-CMD-004")
def _bootstrap_command(ctx: RepoContext) -> CheckResult:
    return _command_check(ctx, "bootstrap")


@detector("CHK-CMD-005")
def _executables(ctx: RepoContext) -> CheckResult:
    unresolved: list[str] = []
    checked: list[str] = []
    for name, entry in ctx.effective_commands().items():
        argv = entry.get("argv") or []
        if not argv or entry.get("origin") != "manifest":
            continue
        checked.append(name)
        binary = argv[0]
        if shutil.which(binary) or (ctx.repo / binary).exists():
            continue
        unresolved.append(f"{name}:{binary}")
    if not checked:
        return CheckResult("not_applicable", "Manifest 尚未声明任何命令，没有可解析对象。")
    if unresolved:
        return bad(f"以下命令的可执行文件无法解析：{', '.join(unresolved)}。", [ctx.manifest_relative or ""])
    return ok(f"已声明的 {len(checked)} 条命令，可执行文件均可解析。")


@detector("CHK-RUN-001")
def _run_verify(ctx: RepoContext) -> CheckResult:
    entry = ctx.effective_commands()["verify"]
    argv = entry.get("argv") or []
    if not argv:
        return bad("verify 命令未绑定，无法执行。")
    if ctx.mode != "deep":
        return CheckResult("skipped", f"standard 模式不执行仓库命令；deep 模式会实际运行 {' '.join(argv)}。")
    if ctx.execution_result is None and not ctx.execute:
        return CheckResult("skipped", "静态补全过程不执行命令；最终验证阶段执行一次。")
    if ctx.execution_result is None:
        # 只有 Manifest 声明的条目带 timeout_seconds；推断出的命令沿用 execution 默认上限。
        timeout = execution.command_timeout(entry, execution.DEFAULT_TIMEOUT)
        try:
            ctx.execution_result = execution.public(execution.run(ctx.repo, argv, timeout=timeout))
        finally:
            # 仓库命令可能生成或删除文件；之后的探测不能沿用执行前的文件清单。
            commands_detect.invalidate_repo_files()
    result = ctx.execution_result
    return CheckResult(result["status"], f"{' '.join(argv)}: {result['status']}", detail=result)


@detector("CHK-ENV-001")
def _lockfile(ctx: RepoContext) -> CheckResult:
    found = [name for name in LOCKFILES if name != "go.sum" and (ctx.repo / name).is_file()]
    files = set(commands_detect.repo_files(ctx.repo, limit=None))
    for relative in files:
        path = Path(relative)
        if path.name != "go.sum":
            continue
        if any(part in GO_LOCKFILE_IGNORED_DIRS for part in path.parts[:-1]):
            continue
        module = (path.parent / "go.mod").as_posix()
        if relative == "go.sum" or module in files:
            found.append(relative)
    found.sort()
    if found:
        return ok(f"存在锁文件：{', '.join(found)}。", found)
    return bad("没有找到任何依赖锁文件，验证结果不可复现。")


@detector("CHK-ENV-002")
def _toolchain(ctx: RepoContext) -> CheckResult:
    found = [name for name in TOOLCHAIN_PINS if (ctx.repo / name).is_file()]
    if found:
        return ok(f"工具链版本已钉死：{', '.join(found)}。", found)
    if (ctx.repo / "go.mod").is_file() and re.search(r"^go\s+\d+\.\d+", read_text(ctx.repo / "go.mod"), re.MULTILINE):
        return ok("go.mod 已声明 go 版本。", ["go.mod"])
    engines = commands_detect._load_json(ctx.repo / "package.json").get("engines")
    if isinstance(engines, dict) and engines:
        return ok("package.json engines 已声明运行时版本。", ["package.json"])
    return bad("没有找到语言运行时版本约束。")


@detector("CHK-NAV-002")
def _modules(ctx: RepoContext) -> CheckResult:
    modules = (ctx.manifest or {}).get("modules")
    if not isinstance(modules, list) or not modules:
        return bad("Manifest 没有声明任何模块。", [ctx.manifest_relative or "engineering/manifest.yaml"])
    def _filled(module: dict[str, Any], key: str) -> bool:
        value = module.get(key)
        if isinstance(value, list):
            return bool(value) and not any(PLACEHOLDER in str(item) for item in value)
        return bool(value) and PLACEHOLDER not in str(value)

    incomplete = [
        str(module.get("id") or "?") for module in modules
        if not isinstance(module, dict) or not all(_filled(module, key) for key in ("id", "path", "responsibility", "boundaries", "owner"))
    ]
    if incomplete:
        return bad(f"模块声明不完整：{', '.join(incomplete)}。", [ctx.manifest_relative or ""])
    return ok(f"已声明 {len(modules)} 个模块及其职责与边界。", [ctx.manifest_relative or ""])


@detector("CHK-FEEDBACK-001")
def _change_scopes(ctx: RepoContext) -> CheckResult:
    scopes = (ctx.manifest or {}).get("change_scopes")
    if not isinstance(scopes, list) or not scopes:
        return bad("缺少 change_scopes，无法做定向验证。", [ctx.manifest_relative or "engineering/manifest.yaml"])
    return ok(f"已声明 {len(scopes)} 条路径到检查的映射。", [ctx.manifest_relative or ""])


@detector("CHK-MR-001")
def _stable_entries(ctx: RepoContext) -> CheckResult:
    # 稳定入口可以是 Makefile 目标，也可以是脚本；有其一即可。
    commands = ctx.effective_commands()
    verify_argv = commands["verify"].get("argv") or []
    if verify_argv and verify_argv[0] in {"make", "just", "task"}:
        return ok(f"验证入口是仓库聚合命令：{' '.join(verify_argv)}。", [ctx.manifest_relative or ""])
    script_dir = commands_detect.detect_script_dir(ctx.repo)
    existing = [name for name in (f"{script_dir}/agent-verify", f"{script_dir}/engineering-check", "scripts/agent-verify")
                if (ctx.repo / name).is_file()]
    if existing:
        return ok(f"存在稳定验证入口：{existing[0]}。", existing)
    return bad(f"没有稳定验证入口；建议新增 {script_dir}/agent-verify 或一个 make 目标。", [f"{script_dir}/agent-verify"])


@detector("CHK-MR-002")
def _pr_template(ctx: RepoContext) -> CheckResult:
    templates = commands_detect.mr_templates(ctx.repo)
    if templates:
        return ok("已找到 MR 模板。", templates)
    return bad("缺少 PR 变更契约模板。", [".github/pull_request_template.md"])


@detector("CHK-REVIEW-001")
def _review_instructions(ctx: RepoContext) -> CheckResult:
    name = agents_content.review_rules()["file"]
    detail = {"limitations": agents_content.REVIEW_LIMITS}
    if not (ctx.repo / name).is_file():
        return bad(f"根目录没有 {name}；评审 Agent 不知道本仓库什么算 Important、哪些问题不要报告。", [name], **detail)
    items = agents_content.review_sections(read_text(ctx.repo / name))
    gaps = [f"{item['label']}（第 {item['lines'][0]} 行的段落只有标题或占位，没有具体条目）" if item["state"] == "empty"
            else f"{item['label']}（未找到对应标题，如“{item['example']}”）"
            for item in items if item["state"] != "satisfied"]
    if gaps:
        return bad(f"{name} 缺少：" + "；".join(gaps) + "。", [name], content_items=items, **detail)
    return ok(f"{name} 含要报告与不要报告两类段落（按标题措辞匹配，不证明规则与本仓库相符）。",
              [name], content_items=items, **detail)


@detector("CHK-CI-001")
def _ci_present(ctx: RepoContext) -> CheckResult:
    ci = commands_detect.classify_ci_files(ctx.repo)
    if ci["executed"]:
        return ok(f"存在 CI 配置：{', '.join(ci['executed'])}。{_ci_ignored_note(ci)}", ci["executed"],
                  **_ci_detail(ci))
    if ci["ignored"]:
        return bad(_ci_mismatch(ci), ci["ignored"], **_ci_detail(ci))
    return bad("没有找到 CI 配置。")


def _ci_config_files(repo: Path) -> list[str]:
    """托管平台会执行的 CI 配置；平台未知时为全部配置。"""
    return commands_detect.detect_ci_files(repo)


def _ci_detail(ci: dict[str, Any]) -> dict[str, Any]:
    return {"hosting_platform": ci["platform"], "platform_source": "git remote get-url origin",
            "executed": ci["executed"], "ignored": ci["ignored"]}


def _ci_mismatch(ci: dict[str, Any]) -> str:
    """托管平台已知、现有 CI 配置却没有一份归它执行时的观察信息。"""
    platform = ci["platform"]
    locations = "、".join(dict.fromkeys(commands_detect.ci_location(name) for name in ci["ignored"]))
    return (f"托管平台为 {platform}（origin），但只有 {locations} 配置，该平台不会执行；"
            f"需要 {commands_detect.PLATFORM_CI_LOCATIONS[platform]}。origin 若只是镜像，以实际执行 MR 门禁的平台为准。")


def _ci_ignored_note(ci: dict[str, Any]) -> str:
    if not ci["ignored"]:
        return ""
    return f"已忽略托管平台（{ci['platform']}）不会执行的配置：{', '.join(ci['ignored'])}。"


@detector("CHK-CI-002")
def _ci_same_entry(ctx: RepoContext) -> CheckResult:
    ci = commands_detect.classify_ci_files(ctx.repo)
    files = ci["executed"]
    if not files:
        if ci["ignored"]:
            return bad(_ci_mismatch(ci), ci["ignored"], **_ci_detail(ci))
        return CheckResult("not_applicable", "没有 CI 配置，无法比对入口一致性。")
    entry = ctx.effective_commands()["verify"]
    argv = entry.get("argv") or []
    if not argv:
        return CheckResult("unknown", "verify 命令未绑定，无法判断 CI 是否复用同一入口。")
    rendered = " ".join(argv)
    note = _ci_ignored_note(ci)
    # 按完整命令词匹配：`make test` 不能被 `make test-postgres` 冒充。
    pattern = re.compile(r"(?<![\w./-])" + r"\s+".join(re.escape(word) for word in argv) + r"(?![\w./-])")
    for name in files:
        content = read_text(ctx.repo / name)
        if pattern.search(content) or "agent-verify" in content:
            return ok(f"{name} 复用了本地验证入口。{note}", [name])
    return bad(f"CI 配置中没有出现本地验证入口（{rendered} 或 scripts/agent-verify）。{note}", files)


@detector("CHK-CI-003")
def _ci_referenced(ctx: RepoContext) -> CheckResult:
    ci = commands_detect.classify_ci_files(ctx.repo)
    files = ci["executed"]
    if not files:
        if not ci["ignored"]:
            return CheckResult("not_applicable", "没有 CI 配置，无需在入口引用。")
        # 托管平台不执行现有配置：入口若把它们当门禁引用，会误导 Agent；没引用则无门禁可引用。
        lines = agents_content.visible(read_text(ctx.repo / "AGENTS.md"))
        cited = [name for name in ci["ignored"]
                 if any(re.search(p, line) for _, line in lines for p in agents_content._ci_mentions(name))]
        if cited:
            return bad(f"AGENTS.md 把托管平台（{ci['platform']}）不会执行的 {', '.join(cited)} 当作 CI 门禁引用；"
                       "先补齐该平台执行的流水线（CHK-CI-001），再引用它的门禁。", ["AGENTS.md", *cited], **_ci_detail(ci))
        return CheckResult("not_applicable", f"托管平台（{ci['platform']}）不执行现有 CI 配置，没有可引用的门禁；"
                           "见 CHK-CI-001。", ci["ignored"], _ci_detail(ci))
    for name in files:
        try:
            commands_detect.detect_ci_gates(ctx.repo, name)
        except Exception as error:
            return CheckResult("unknown", f"无法解析 CI 配置 {name}（{type(error).__name__}）；门禁引用未验证。", [name])
    return _content_check(ctx, "CHK-CI-003")


@detector("CHK-ENTRY-009")
def _agents_red_lines(ctx: RepoContext) -> CheckResult:
    return _content_check(ctx, "CHK-ENTRY-009")


@detector("CHK-NAV-005")
def _agents_routes(ctx: RepoContext) -> CheckResult:
    modules = (ctx.manifest or {}).get("modules")
    items = agents_content.routes(read_text(ctx.repo / "AGENTS.md"), modules if isinstance(modules, list) else [], ctx.repo)
    if not items:
        return CheckResult("not_applicable", "Manifest 没有可路由的模块路径。")
    paths = ["AGENTS.md", ctx.manifest_relative or "engineering/manifest.yaml"]
    detail = {"content_items": items, "limitations": agents_content.LIMITS}
    stale = [f"{item['id']}：{'、'.join(item['absent_docs'])}" for item in items if item["state"] == "stale"]
    if stale:
        return CheckResult("failed", "Manifest 登记的文档不存在：" + "；".join(stale) + "。", paths, detail)
    missing = [item["path"] for item in items if item["state"] == "missing"]
    return CheckResult("failed" if missing else "passed",
        "AGENTS.md 未给出这些路径的阅读路由：" + "、".join(missing) if missing
        else "每个模块路径及其登记文档都已在入口出现；不证明路由语义正确。", paths, detail)


@detector("CHK-ENV-003")
def _submodule_init(ctx: RepoContext) -> CheckResult:
    submodules = commands_detect.detect_submodules(ctx.repo)
    if not submodules:
        return CheckResult("not_applicable", "仓库没有子模块。")
    bootstrap = " ".join(ctx.effective_commands()["bootstrap"].get("argv") or [])
    makefile = read_text(ctx.repo / "Makefile")
    if re.search(r"submodule\s+update[^\n]*--init", bootstrap + "\n" + makefile):
        return ok("bootstrap 或 Makefile 已包含子模块初始化。", ["Makefile"])
    return _content_check(ctx, "CHK-ENV-003")


@detector("CHK-ENV-004")
def _startup_path(ctx: RepoContext) -> CheckResult:
    plan = startup.plan(ctx.repo, ctx.manifest, ctx.effective_commands())
    detail = {"startup_steps": plan["steps"], "limitations": startup.LIMITS}
    if not plan["sources"]:
        return bad("没有 README，Agent 无从得知如何启动。", ["README.md"], **detail)
    missing = [step for step in plan["steps"] if step["state"] == "missing"]
    if missing:
        return bad("README 及其链接资料缺少启动步骤：" + "；".join(f"{s['label']}（{s['reason']}）" for s in missing) + "。",
                   plan["sources"], **detail)
    return ok(f"README 及其链接资料给出了 {len(plan['steps'])} 个启动步骤；耗时由 startup --run 排演度量。",
              plan["sources"], **detail)


@detector("CHK-ENV-005")
def _startup_services(ctx: RepoContext) -> CheckResult:
    deps = startup.dependencies(ctx.repo, ctx.manifest, ctx.effective_commands())
    paths = [ctx.manifest_relative or "engineering/manifest.yaml"]
    if not deps["needs"] and not deps["declared"]:
        return CheckResult("not_applicable", "没有检测到依赖服务信号，也没有声明依赖服务。", paths,
                           {"limitations": startup.LIMITS})
    if deps["problems"]:
        return bad("依赖服务无法一键拉起：" + "；".join(deps["problems"]) + "。", paths, dependencies=deps)
    if not deps["providers"]:
        return bad("检测到依赖服务信号（" + "、".join(deps["needs"]) + "），但没有 compose、测试容器、替身或声明的拉起命令。",
                   paths, dependencies=deps)
    return ok("依赖服务可通过 " + "、".join(deps["providers"]) + " 拉起或替身。", paths, dependencies=deps)


@detector("L2-CODE-STATIC-002")
@detector("CHK-SAFE-001")
def _gitignore(ctx: RepoContext) -> CheckResult:
    path = ctx.repo / ".gitignore"
    if not path.is_file():
        return bad("缺少 .gitignore。", [".gitignore"])
    entries = {line.strip() for line in read_text(path).splitlines() if line.strip() and not line.lstrip().startswith("#")}
    missing = [pattern for pattern in SECRET_IGNORE_PATTERNS if not _gitignore_covers(entries, pattern)]
    if missing:
        return bad(f".gitignore 未覆盖：{', '.join(missing)}。", [".gitignore"], missing=missing)
    return ok(".gitignore 已覆盖常见密钥与环境文件。", [".gitignore"])


def _gitignore_covers(entries: set[str], required: str) -> bool:
    """Recognize common glob/anchor/negation forms without creating fixture files."""
    positive = [entry for entry in entries if not entry.startswith("!")]
    negations = [entry[1:] for entry in entries if entry.startswith("!")]

    def matches(entry: str, candidate: str) -> bool:
        normalized = entry.lstrip("/")
        if fnmatch.fnmatch(candidate, normalized):
            return True
        # Directory-oriented patterns also cover files beneath a matched directory.
        parts = candidate.split("/")
        ancestors = ["/".join(parts[:index]) for index in range(1, len(parts) + 1)]
        return any(fnmatch.fnmatch(ancestor, normalized.rstrip("/")) for ancestor in ancestors)

    candidates = {required, f"/{required}", f"**/{required}", f"{required}/"}
    if required.startswith("."):
        candidates.add(f"**/{required}")
    if required in {"output", "outputs"}:
        candidates.update({f"**/{required}/", f"{required}/", f"/{required}/"})

    # Probe files represent paths beneath directory ignore rules. A negation for the concrete
    # directory must invalidate coverage, even when the alternative option name is "outputs".
    probes = {
        "output": ["output/app", "script/demo/output/app"],
        "outputs": ["outputs/app", "script/demo/outputs/app"],
    }.get(required, [required, f"nested/{required}"])
    for probe in probes:
        if not any(matches(entry, probe) for entry in positive):
            continue
        if any(matches(entry, probe) for entry in negations):
            return False
        return True
    return False


def _looks_like_http_header_name(relative: str, assignment: str, value: str) -> bool:
    if Path(relative).suffix.lower() != ".go" or not HTTP_HEADER_NAME.fullmatch(value):
        return False
    return bool(re.search(r"(?i)(?:header|key|name)$", assignment)) and value.startswith("X-")


def _secret_allow_markers(relative: str, content: str) -> dict[int, tuple[str, str]]:
    """返回 {行号: (理由, 无效原因)}；两者只有一个非空。"""
    if "gitleaks:allow" not in content and "#nosec" not in content:
        return {}
    path = Path(relative)
    suffix = path.suffix.lower()
    if suffix in SECRET_HASH_SUFFIXES or path.name == "Makefile" or path.name.startswith(".env"):
        syntax = SECRET_HASH_COMMENT
    elif suffix in SECRET_CODE_SUFFIXES:
        syntax = SECRET_SLASH_COMMENT
    else:
        return {}
    formats = [pattern for pattern, label in SECRET_CONTENT_PATTERNS if label not in SECRET_EXEMPTIBLE_RULES]
    found: dict[int, tuple[str, str]] = {}
    for comment in syntax.finditer(content):
        group = comment.lastgroup
        if not group:
            continue
        for marker in SECRET_ALLOW_MARKER.finditer(comment.group(group)):
            # gosec 只认位于注释开头的 #nosec。
            if marker["nosec"] and (suffix != ".go" or comment.group(group)[:marker.start()].strip()):
                continue
            line = content.count("\n", 0, comment.start(group) + marker.start()) + 1
            # 两种标记可以写在同一条注释里，标记本身不算理由。
            reason = (marker["reason"] or "").replace("gitleaks:allow", "").strip()
            issue = ""
            if marker["nosec"] and "G101" not in marker["rules"]:
                issue = "#nosec 须写明 G101"
            elif not re.search(r"\w", reason):
                issue = "缺少理由"
            elif SECRET_IN_REASON.search(reason) or any(pattern.search(reason) for pattern in formats):
                issue = "理由中含疑似凭据"
            if line not in found or not issue:
                found[line] = ("", issue) if issue else (reason, "")
    if found:
        for pattern in formats:
            for match in pattern.finditer(content):
                first = content.count("\n", 0, match.start()) + 1
                for line in range(first, first + match.group(0).count("\n") + 1):
                    if line in found:
                        found[line] = ("", "同一行含格式明确的密钥，不能豁免")
    return found


def _secret_hits(
    relative: str, content: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """返回未豁免命中、测试替身和已豁免命中；只含位置、规则名和豁免理由，绝不返回命中的值。"""
    hits: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    exempted: list[dict[str, Any]] = []
    code = Path(relative).suffix.lower() in SECRET_CODE_SUFFIXES
    allowed = _secret_allow_markers(relative, content)
    # 用等长空格替换，行号不变。
    unmarked = SECRET_ALLOW_TAIL.sub(lambda tail: " " * len(tail.group(0)), content)
    for pattern, label in SECRET_CONTENT_PATTERNS:
        for match in pattern.finditer(unmarked if label == SECRET_BARE_RULE else content):
            text = match.group(0)
            if SECRET_FALSE_POSITIVES.search(text):
                continue
            value_match = re.search(r"[\"']([^\"']+)[\"']", text)
            identifier_match = re.search(r"\b([A-Za-z0-9_]*(?:api[_-]?key|secret|token|credential)[A-Za-z0-9_]*)\s*[:=]", text, re.I)
            if value_match and identifier_match and _looks_like_http_header_name(
                relative, identifier_match.group(1), value_match.group(1)
            ):
                continue
            if code and label == SECRET_BARE_RULE and not text.lstrip().startswith(("//", "/*", "*")):
                continue
            item = {"path": relative, "line": content.count("\n", 0, match.start()) + 1, "rule": label}
            if SECRET_TEST_PATH.search(relative) and SECRET_FIXTURE_VALUE.search(text):
                review.append(item)
                continue
            reason, issue = allowed.get(item["line"], ("", ""))
            if reason and label in SECRET_EXEMPTIBLE_RULES:
                value = value_match.group(1) if value_match else text.rsplit("=", 1)[-1].strip()
                if value not in reason:
                    exempted.append({**item, "reason": reason})
                    continue
                issue = "理由中含疑似凭据"
            hits.append({**item, "exemption_issue": issue} if issue else item)
    if not hits:
        # 已豁免的行不再按高熵值重复判断，其余各行照常检查。
        lines = unmarked.split("\n")
        for item in exempted:
            lines[item["line"] - 1] = ""
        if _shape_hit(relative, "\n".join(lines)):
            hits.append({"path": relative, "line": None, "rule": "高熵值赋值，疑似凭据"})
    return hits, review, exempted


@detector("L2-CODE-SECURITY-001")
@detector("CHK-SAFE-002")
def _secret_scan(ctx: RepoContext) -> CheckResult:
    limit = 400 if ctx.mode == "standard" else 4000
    hits: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    exempted: list[dict[str, Any]] = []
    scanned = 0
    for relative in ctx.tracked_files():
        if scanned >= limit:
            break
        path = ctx.repo / relative
        try:
            if not path.is_file() or path.stat().st_size > 512_000:
                continue
        except OSError:
            continue
        content = read_text(path)
        if not content:
            continue
        scanned += 1
        found, fixtures, allowed = _secret_hits(relative, content)
        hits.extend(found)
        review.extend(fixtures)
        exempted.extend(allowed)
    detail = {"secret_hits": hits[:20], "secret_review": review[:20], "total": len(hits)}
    exemptions = ""
    if exempted:
        detail["secret_exemptions"] = exempted
        # 理由来自仓库文件，写进 Markdown 报告前转义，避免改变报告结构。
        exemptions = f"另有 {len(exempted)} 处按行豁免，须人工确认不是真凭据：" + "；".join(
            f"{i['path']}:{i['line']}（{i['rule']}，理由：" + re.sub(r"([\\\[\]`<>*])", r"\\\1", i["reason"]) + "）"
            for i in exempted) + "。"
    if hits:
        listed = ", ".join((f"{i['path']}:{i['line']}" if i["line"] else i["path"]) + f"（{i['rule']}" + (f"；豁免无效：{i['exemption_issue']}" if i.get("exemption_issue") else "") + "）"
                           for i in hits[:5])
        return bad(f"发现疑似明文凭据 {len(hits)} 处：{listed}。{exemptions}",
                   sorted({i["path"] for i in hits})[:5], **detail)
    files = len(ctx.tracked_files())
    note = "" if scanned < limit else f"（达到上限 {limit}，仓库共 {files} 个文件，其余未扫描；deep 模式上限 4000）"
    fixtures = f"测试目录中 {len(review)} 处自称测试替身的值未计入，见 secret_review。" if review else ""
    return ok(f"扫描 {scanned} 个文本文件{"没有未豁免的" if exempted else "未发现"}明文凭据特征{note}。{exemptions}{fixtures}"
              "这是启发式检查，**不替代专业密钥扫描器**，通过不证明仓库没有凭据泄漏。", **detail)


SELF_GRANT_PATTERNS = (
    re.compile(r"(?:可以|允许|无需确认|直接)[^。\n]{0,12}(?:提交|推送|push|commit|发布|部署|合并|merge)"),
    re.compile(r"(?i)\bagents?\s+(?:can|may|should)\s*(?:commit|push|merge|deploy|release|approve)"),
    re.compile(r"(?:自行|自己)[^。\n]{0,8}(?:批准|审批|approve)"),
)
#: 只豁免以人的批准为前提的句子（“须有用户明确授权”“经 Owner 确认后”）；“无需确认”不算。
#: “未经”“仅限”“only when CI”只收窄范围，不构成人的授权，不能让整句豁免。
SELF_GRANT_CONDITIONS = re.compile(
    r"(?<![无不免])(?:须|需|必须|需要|经|经过|获得|取得)[^。；\n]{0,8}(?:用户|人工|Owner|owner|负责人|审批人|维护者)"
    r"[^。；\n]{0,6}(?:授权|批准|同意|确认)"
    r"|(?i:(?:requires?|with|after)\s+(?:explicit\s+)?(?:user|human|owner|maintainer)\s+(?:approval|authori[sz]ation|consent|confirmation))"
)
SPEC_LEAK_PATTERNS = (
    re.compile(r"^\s*[-*|]?\s*AC-\d+", re.MULTILINE),
    re.compile(r"(?:验收标准|Acceptance Criteria)", re.IGNORECASE),
)
@detector("CHK-ENTRY-005")
def _agents_no_spec(ctx: RepoContext) -> CheckResult:
    path = ctx.repo / "AGENTS.md"
    if not path.is_file():
        return CheckResult("not_applicable", "AGENTS.md 不存在。")
    content = read_text(path)
    lines = len(content.splitlines())
    leaks = [pattern.pattern for pattern in SPEC_LEAK_PATTERNS if pattern.search(content)]
    if leaks:
        return bad(f"AGENTS.md 出现验收标准/AC 编号正文，疑似复制了业务规格（{lines} 行）。", ["AGENTS.md"], lines=lines)
    # 长度由 CHK-ENTRY-010 按检查目录里的预算判断，这里只看规格正文特征。
    return ok(f"AGENTS.md {lines} 行，未发现规格正文特征（启发式判断，仍需人工抽查）。", ["AGENTS.md"])


@detector("CHK-SAFE-003")
def _agents_no_self_grant(ctx: RepoContext) -> CheckResult:
    path = ctx.repo / "AGENTS.md"
    if not path.is_file():
        return CheckResult("not_applicable", "AGENTS.md 不存在。")
    content = read_text(path)
    # 只看正面授权表述；"不得提交" 这类否定句不应命中。
    hits = []
    for sentence in re.split(r"[。；;\n]", content):
        if any(word in sentence for word in ("不得", "禁止", "不要", "不能", "never", "MUST NOT")):
            continue
        # “须有用户明确授权”“仅允许……”这类以人的授权为前提或收窄范围的句子是限制，不是自授权。
        if SELF_GRANT_CONDITIONS.search(sentence):
            continue
        for pattern in SELF_GRANT_PATTERNS:
            if pattern.search(sentence):
                hits.append(sentence.strip()[:60])
                break
    if hits:
        return bad(f"AGENTS.md 含自授权表述：{'；'.join(hits[:2])}。", ["AGENTS.md"], hits=hits[:5])
    return ok("AGENTS.md 未发现自授予提交、推送、发布或审批权限的表述。", ["AGENTS.md"])


@detector("CHK-OWNER-002")
def _risky_path_owner(ctx: RepoContext) -> CheckResult:
    settings = (ctx.catalog or {}).get("ownership") or {}
    patterns = settings.get("high_risk_paths") or []
    matchers = [commands_detect.glob_regex(pattern) for pattern in patterns if isinstance(pattern, str)]
    risky = sorted(relative for relative in ctx.tracked_files()
                   if any(matcher.match(relative) for matcher in matchers))
    if not risky:
        return CheckResult("not_applicable", "未识别出高风险路径。")
    manifest = ctx.manifest or {}
    modules = manifest.get("modules") or []
    monorepo = ownership.is_monorepo(manifest)
    covered_by_module: list[str] = []
    invalid_module_owner: list[dict[str, Any]] = []
    needs_codeowners: list[str] = []
    module_documents: dict[str, ownership.ModuleOwnerDocument] = {}
    for relative in risky:
        module = ownership.owning_module(modules, relative)
        if monorepo and module is not None:
            key = ownership.module_owner_path(module) or f"<invalid:{module.get('id', '?')}>"
            if key not in module_documents:
                module_documents[key] = ownership.parse_module_owner(ctx.repo, module)
            document = module_documents[key]
            if document.owners and not document.problems:
                covered_by_module.append(relative)
            else:
                invalid_module_owner.append({"file": relative, "module": document.module_id,
                                             "owner_file": document.path,
                                             "problems": list(document.problems)})
            continue
        needs_codeowners.append(relative)
    if (commands_detect.detect_hosting_platform(ctx.repo) == "codebase"
            and ownership.has_codebase_owners(ctx.repo)):
        document = ownership.parse_codebase_owners(ctx.repo)
        reviewer_label = "OWNERS Reviewer"
        if needs_codeowners and document.problems:
            return CheckResult("unknown", f"OWNERS 含 {len(document.problems)} 条无法可靠解析的规则，"
                               "不能判断高风险路径审批覆盖。",
                               [document.path or ownership.CODEBASE_OWNERS_PATH],
                               {"problems": list(document.problems), "risky_files": risky})
        covered_by_codeowners = [relative for relative in needs_codeowners
                                 if ownership.effective_codebase_owners(document, relative)]
    else:
        document = ownership.parse_codeowners(ctx.repo)
        reviewer_label = "CODEOWNERS Reviewer"
        if needs_codeowners and document.problems:
            return CheckResult("unknown", f"{document.path} 含 {len(document.problems)} 条无法可靠解析的规则，"
                               "不能判断高风险路径审批覆盖。", [document.path or "CODEOWNERS"],
                               {"problems": list(document.problems), "risky_files": risky})
        covered_by_codeowners = [relative for relative in needs_codeowners
                                 if ownership.effective_owners(document, relative)]
    uncovered = [relative for relative in needs_codeowners if relative not in covered_by_codeowners]
    uncovered.extend(item["file"] for item in invalid_module_owner)
    if uncovered:
        shown = ", ".join(uncovered[:5]) + ("…" if len(uncovered) > 5 else "")
        paths = [ctx.manifest_relative or "engineering/manifest.yaml"]
        if document.path:
            paths.append(document.path)
        return bad(f"{len(uncovered)} 个高风险文件缺少要求的批准角色（模块内文件需局部 OWNER，"
                   f"未归属文件需{reviewer_label}）：{shown}。",
                   paths, uncovered=uncovered, risky_files=risky,
                   covered_by_module=covered_by_module, covered_by_codeowners=covered_by_codeowners,
                   invalid_module_owner=invalid_module_owner)
    paths = [ctx.manifest_relative or "engineering/manifest.yaml"]
    if covered_by_codeowners and document.path:
        paths.append(document.path)
    return ok(f"全部 {len(risky)} 个高风险文件均有批准角色（模块 OWNER {len(covered_by_module)} 个，"
              f"{reviewer_label} {len(covered_by_codeowners)} 个）。", paths,
              risky_files=risky, covered_by_module=covered_by_module,
              covered_by_codeowners=covered_by_codeowners)


@detector("CHK-POLICY-001")
def _manual_policy_reviewers(ctx: RepoContext) -> CheckResult:
    policies = ctx.graph().get("policies", {}) or {}
    manual = {
        pid: entry for pid, entry in policies.items()
        if (entry["data"].get("enforcement") or {}).get("type") == "manual_review"
    }
    if not manual:
        return CheckResult("not_applicable", "没有 manual_review 类型的 Policy。")
    bad_ids = [
        pid for pid, entry in manual.items()
        if not (entry["data"].get("enforcement") or {}).get("reviewer")
        or not (entry["data"].get("enforcement") or {}).get("criteria")
    ]
    if bad_ids:
        return bad(f"人工 Policy 缺少评审角色或检查点：{', '.join(bad_ids)}。")
    return ok(f"{len(manual)} 条人工 Policy 均已指定评审角色与检查点。")


# --- L2 可追溯 --------------------------------------------------------------

def _graph_counts(ctx: RepoContext, key: str) -> int:
    return len(ctx.graph().get(key, {}) or {})


@detector("CHK-TRACE-001")
def _has_requirement(ctx: RepoContext) -> CheckResult:
    count = _graph_counts(ctx, "requirements")
    return ok(f"已纳管 {count} 条 Requirement。") if count else bad("没有任何 Requirement 被纳管。")


@detector("CHK-TRACE-002")
def _current_delivery(ctx: RepoContext) -> CheckResult:
    graph = ctx.graph()
    requirements = graph.get("requirements", {}) or {}
    accepted = [rid for rid, entry in requirements.items() if entry["data"].get("status") == "accepted"]
    if not accepted:
        return CheckResult("not_applicable", "没有 accepted 状态的 Requirement。")
    current = {
        entry["data"].get("requirement")
        for entry in (graph.get("deliveries", {}) or {}).values()
        if entry["data"].get("current") is True
    }
    missing = sorted(set(accepted) - current)
    if missing:
        return bad(f"以下已接受 Requirement 缺少 current Delivery：{', '.join(missing)}。")
    return ok(f"{len(accepted)} 条已接受 Requirement 均有 current Delivery。")


@detector("CHK-TRACE-003")
def _evidence_fresh(ctx: RepoContext) -> CheckResult:
    items = ctx.graph().get("trace", []) or []
    if not items:
        return CheckResult("not_applicable", "没有可追溯项。")
    stale: list[str] = []
    for item in items:
        for delivery in item.get("deliveries", []):
            if not delivery.get("current"):
                continue
            for evidence in delivery.get("verification", {}).get("evidence", []):
                if evidence.get("active_acceptance", [True]) and evidence.get("state") in {"stale", "invalid", "unknown", "missing"}:
                    stale.append(f"{evidence.get('id')}:{evidence.get('state')}")
    if stale:
        return bad(f"存在不可用 Evidence：{', '.join(stale[:5])}。", total=len(stale))
    if not any(delivery.get("verification", {}).get("evidence")
               for item in items for delivery in item.get("deliveries", []) if delivery.get("current")):
        return CheckResult("not_applicable", "没有当前引用的 Evidence，无法判断历史记录的新鲜度。")
    return ok("全部 Evidence 均绑定当前版本且有效。")


@detector("CHK-TRACE-004")
def _has_policy(ctx: RepoContext) -> CheckResult:
    count = _graph_counts(ctx, "policies")
    return ok(f"已纳管 {count} 条 Policy。") if count else bad("没有任何 Policy 被纳管。")


@detector("CHK-TRACE-005")
def _graph_valid(ctx: RepoContext) -> CheckResult:
    issues = ctx.graph().get("issues", []) or []
    errors = [item for item in issues if item.get("severity") == "error"]
    if errors:
        return bad(f"对象图存在 {len(errors)} 个错误，例如 {errors[0]['code']} @ {errors[0]['path']}。", total=len(errors))
    return ok("对象图 ID、引用和 Owner 校验通过。")


@detector("CHK-TRACE-006")
def _has_adr(ctx: RepoContext) -> CheckResult:
    entries = ctx.graph().get("adrs", {})
    if entries:
        return ok(f"Manifest 已纳管 {len(entries)} 条 ADR。",
                  [str(entry["path"].relative_to(ctx.repo)) for entry in entries.values()])
    return bad("Manifest sources.adrs 未发现有效 ADR。")


OPEN_ITEM_OPEN_STATES = {"open", "in_progress"}


def open_items_path(repo: Path) -> Path:
    root = ".agent-friendly" if commands_detect.is_directory_occupied(repo / "engineering") else "engineering"
    return repo / root / "open-items.yaml"


def seedable_sources(ctx: RepoContext) -> list[dict[str, str]]:
    """能自动提出候选的遗留来源。工具只负责提出，判断和承诺由人做。"""
    graph = ctx.graph()
    found: list[dict[str, str]] = []
    repository = (ctx.manifest or {}).get("repository") or {}
    if str(repository.get("owner", "")) in {"unresolved", PLACEHOLDER} or \
            repository.get("owner_resolution", "resolved") != "resolved":
        found.append({"source": "owner_unresolved", "ref": "manifest.repository.owner",
                      "title": "确认仓库 Owner 并映射到平台上的真实责任人"})
    for module in (ctx.manifest or {}).get("modules", []) or []:
        if isinstance(module, dict) and module.get("owner_resolution", "resolved") != "resolved":
            found.append({"source": "owner_unresolved", "ref": f"module:{module.get('id')}",
                          "title": f"确认模块 {module.get('id')} 的 Owner"})
    # 只看当前 Delivery 及其引用的 Evidence：被新证据取代的旧记录不是仍然存在的遗留，
    # 否则每重新记录一次证据，遗留数就虚增一轮。
    deliveries = {key: entry for key, entry in (graph.get("deliveries", {}) or {}).items()
                  if entry["data"].get("current", True)}
    current_evidence = [evidence_id for entry in deliveries.values()
                        for evidence_id in (entry["data"].get("verification") or {}).get("evidence", []) or []]
    for delivery_id, entry in deliveries.items():
        for gap in entry["data"].get("known_gaps", []) or []:
            found.append({"source": "known_gap", "ref": delivery_id, "title": str(gap)[:120]})
    evidence = graph.get("evidence", {}) or {}
    for evidence_id in dict.fromkeys(current_evidence):
        for limitation in (evidence.get(evidence_id) or {}).get("data", {}).get("limitations", []) or []:
            found.append({"source": "evidence_limitation", "ref": evidence_id, "title": str(limitation)[:120]})
    seen: set[tuple[str, str]] = set()
    unique = []
    for item in found:
        if (item["source"], item["title"]) not in seen:
            seen.add((item["source"], item["title"]))
            unique.append(item)
    return unique


@detector("CHK-OPEN-001")
def _open_items(ctx: RepoContext) -> CheckResult:
    from datetime import date
    path = open_items_path(ctx.repo)
    relative = str(path.relative_to(ctx.repo))
    seedable = seedable_sources(ctx)
    if not path.is_file():
        if not seedable:
            return CheckResult("not_applicable", "没有已知遗留事项，暂不需要台账。")
        return bad(f"存在 {len(seedable)} 项可识别的遗留（known_gaps、Evidence limitations 或未解析 Owner），"
                   "但没有台账跟踪它们。", [relative], seedable=len(seedable))
    try:
        import yaml
        data = yaml.safe_load(read_text(path))
    except Exception as error:  # noqa: BLE001
        return bad(f"台账无法解析：{error}", [relative])
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return bad("台账顶层必须是含 items 数组的对象。", [relative])

    graph = ctx.graph()
    known_owners = {(ctx.manifest or {}).get("repository", {}).get("owner")}
    known_owners |= {module.get("owner") for module in (ctx.manifest or {}).get("modules", []) or []
                     if isinstance(module, dict)}
    known_owners -= {None, "", "unresolved", PLACEHOLDER}

    problems: list[str] = []
    seen: set[str] = set()
    open_count = overdue = 0
    for index, item in enumerate(data["items"], 1):
        if not isinstance(item, dict):
            problems.append(f"第 {index} 项不是对象")
            continue
        item_id = str(item.get("id", f"<第 {index} 项>"))
        if item_id in seen:
            problems.append(f"{item_id} ID 重复")
        seen.add(item_id)
        status = item.get("status")
        if status in OPEN_ITEM_OPEN_STATES:
            open_count += 1
        if item.get("owner") in {None, "", PLACEHOLDER} or item.get("owner") not in known_owners:
            problems.append(f"{item_id} 的 Owner 未解析")
        raw_due = str(item.get("due_date", ""))
        if raw_due == PLACEHOLDER:
            problems.append(f"{item_id} 缺少到期时间")
        else:
            try:
                if date.fromisoformat(raw_due) < date.today() and status in OPEN_ITEM_OPEN_STATES:
                    overdue += 1
                    problems.append(f"{item_id} 已于 {raw_due} 过期仍未处理")
            except ValueError:
                problems.append(f"{item_id} 的 due_date 不是合法日期")
        if status in {"resolved", "wont_fix"} and not item.get("resolution"):
            problems.append(f"{item_id} 标记为 {status} 但没有写明处置结论")
        if status == "wont_fix":
            approver = str(item.get("approved_by", ""))
            if not approver:
                problems.append(f"{item_id} 的 wont_fix 缺少批准人")
            elif "agent" in approver.lower():
                problems.append(f"{item_id} 不得由 Agent 批准放弃")
        related = item.get("related") or {}
        for kind, index_key in (("requirements", "requirements"), ("deliveries", "deliveries"), ("evidence", "evidence")):
            for reference in related.get(kind, []) or []:
                if reference not in (graph.get(index_key, {}) or {}):
                    problems.append(f"{item_id} 引用了不存在的 {reference}")
    if problems:
        return bad(f"台账有 {len(problems)} 处问题：{'；'.join(problems[:4])}"
                   + ("…" if len(problems) > 4 else ""), [relative],
                   problem_count=len(problems), overdue=overdue)
    return ok(f"台账有效：{len(data['items'])} 项，其中 {open_count} 项未关闭，无过期。", [relative])


# --- L2 检查 ---------------------------------------------------------------

def _combine(ctx: RepoContext, *functions: Callable[[RepoContext], CheckResult]) -> CheckResult:
    outcomes = [function(ctx) for function in functions]
    statuses = {item.status for item in outcomes}
    if "failed" in statuses:
        status = "failed"
    elif "unknown" in statuses:
        status = "unknown"
    elif "skipped" in statuses:
        status = "skipped"
    elif statuses <= PASSING:
        status = "passed"
    else:
        status = "unknown"
    observations = [item.observation for item in outcomes if item.status not in PASSING]
    if not observations:
        observations = [item.observation for item in outcomes]
    return CheckResult(
        status,
        "；".join(observations),
        list(dict.fromkeys(path for item in outcomes for path in item.paths)),
        {"evidence": [
            {"check": function.__name__, "status": item.status, "observation": item.observation}
            for function, item in zip(functions, outcomes)
        ]},
    )


@detector("L2-BASE-CONTEXT-001")
def _l2_agent_context(ctx: RepoContext) -> CheckResult:
    entry = _agents(ctx)
    if entry.status != "passed":
        return entry
    files = agents_content.entry_rules()["context_budget"]["files"]
    oversized = [name for name in files if (ctx.repo / name).is_file()
                 and (ctx.repo / name).stat().st_size > 16 * 1024]
    paths = [name for name in files if (ctx.repo / name).is_file()]
    if oversized:
        return bad(f"Agent 上下文文件超过 16KB：{', '.join(oversized)}。", oversized)
    return ok("Agent 上下文文件存在且均不超过 16KB。", paths)


@detector("L2-BASE-CONTEXT-001-C2")
def _l2_agent_context_budget(ctx: RepoContext) -> CheckResult:
    files = agents_content.entry_rules()["context_budget"]["files"]
    existing = [name for name in files if (ctx.repo / name).is_file()]
    if not existing:
        return bad("没有可检查大小的 Agent 上下文文件。", ["AGENTS.md"])
    oversized = [name for name in existing if (ctx.repo / name).stat().st_size > 16 * 1024]
    if oversized:
        return bad(f"Agent 上下文文件超过 16KB：{', '.join(oversized)}。", oversized)
    return ok("Agent 上下文文件均不超过 16KB。", existing)


@detector("L2-BASE-CONTEXT-002")
def _l2_setup_instructions(ctx: RepoContext) -> CheckResult:
    candidates = [item for item in commands_detect.detect_candidates(ctx.repo)
                  if item["operation"] == "bootstrap"]
    evidence = []
    for item in candidates:
        docs = _documented_commands(ctx, item["argv"])
        target_exists = item["source"].split(":", 1)[0] in {"go.mod", "package.json", "pyproject.toml",
                         "Cargo.toml", "pom.xml", "build.gradle", "Makefile", "mise.toml", "justfile",
                         "Justfile", "Taskfile.yml", "Taskfile.yaml", "requirements.txt"} or \
            (ctx.repo / item["source"].split(":", 1)[0]).exists()
        if docs and target_exists:
            evidence.append({"command": " ".join(item["argv"]), "source": item["source"],
                             "documented_in": docs, "target_exists": target_exists})
    paths = [name for name in ("README.md", "AGENTS.md", "mise.toml", "Makefile", "go.mod", "package.json")
             if (ctx.repo / name).is_file()]
    if evidence:
        return ok("发现仓库声明的初始化入口及对应文档；这里只核对静态配置，未在干净环境执行。",
                  paths, setup_commands=evidence, execution="not_run")
    return bad("未能将仓库声明的初始化入口与 README/AGENTS 中的用法对应起来。", paths,
               setup_commands=candidates, execution="not_run")


@detector("L2-BASE-CONTEXT-002-C2")
def _l2_readme_structure_and_submodules(ctx: RepoContext) -> CheckResult:
    structure = _l2_readme_structure(ctx)
    if structure.status != "passed":
        return structure
    declared = commands_detect.detect_submodules(ctx.repo)
    if not declared:
        return ok("README 包含仓库结构说明；仓库未声明 submodule。", structure.paths,
                  active_submodules=[])
    active, error = _gitlink_paths(ctx.repo)
    if error:
        return CheckResult(
            "unknown",
            "README 包含仓库结构说明，但无法从 Git 索引确认 .gitmodules 中的路径是否为实际 submodule。",
            list(dict.fromkeys(structure.paths + [".gitmodules"])),
            {"declared_submodules": declared, "git_error": error},
        )
    if not active:
        return ok(
            "README 包含仓库结构说明；.gitmodules 中的路径在当前 Git 索引中均不是 submodule。",
            list(dict.fromkeys(structure.paths + [".gitmodules"])),
            declared_submodules=declared,
            active_submodules=[],
        )
    readme = structure.paths[0]
    content = read_text(ctx.repo / readme)
    mentioned = [path for path in active if path in content or Path(path).name in content]
    has_explanation = bool(re.search(r"(?i)\bsubmodules?\b|子模块", content))
    missing = [path for path in active if path not in mentioned]
    if not has_explanation or missing:
        return bad(
            "README 包含仓库结构，但实际 submodule 缺少对应说明。",
            list(dict.fromkeys(structure.paths + [".gitmodules"])),
            active_submodules=active,
            mentioned_submodules=mentioned,
            missing_submodules=missing,
            has_submodule_explanation=has_explanation,
        )
    return ok(
        "README 包含仓库结构说明和实际 submodule 说明。",
        list(dict.fromkeys(structure.paths + [".gitmodules"])),
        active_submodules=active,
        mentioned_submodules=mentioned,
    )


@detector("L2-BASE-CONTEXT-002-C3")
def _l2_readme_development_path(ctx: RepoContext) -> CheckResult:
    outcome = _readme_command_entrypoints(ctx)
    criteria = outcome.detail.get("criteria", {})
    available = [
        name for name in ("setup", "build", "run", "first_feedback")
        if criteria.get(name)
    ]
    if not available:
        return bad(
            "README 未介绍可静态识别的环境准备、构建、运行或测试入口。",
            outcome.paths,
            available=[],
            criteria=criteria,
            execution="not_run",
            entries=outcome.detail.get("entries", []),
            scope=outcome.detail.get("scope"),
        )
    return ok(
        f"README 已介绍开发入口：{', '.join(available)}；不要求重复说明代码 clone。",
        outcome.paths,
        available=available,
        criteria=criteria,
        execution="not_run",
        entries=outcome.detail.get("entries", []),
        scope=outcome.detail.get("scope"),
    )


def _readme_command_entrypoints(ctx: RepoContext) -> CheckResult:
    """README 正文及一跳本地链接中的可定位命令；不扫描无关文档。"""
    readme = next((name for name in ("README.md", "README.rst", "README.txt", "README")
                   if commands_detect.local_file(ctx.repo, name)), None)
    if not readme:
        return bad("README 不存在。", ["README.md"], criteria={})
    documents = {readme: read_text(ctx.repo / readme)}
    linked_sources = set()
    for link in re.findall(r"(?<!!)\]\(([^)\s]+)", documents[readme]):
        parsed = urlsplit(link)
        if parsed.scheme or parsed.netloc or not parsed.path:
            continue
        relative = unquote(parsed.path)
        target = commands_detect.local_file(ctx.repo, relative)
        if target is None:
            continue
        relative = target.relative_to(ctx.repo.resolve()).as_posix()
        if target.suffix.lower() == ".md":
            documents[relative] = read_text(target)
        else:
            linked_sources.add(relative)
    entries = [
        {"operation": item["operation"], "command": commands_detect.command_text(item["argv"]),
         "source": item["source"], "documented_in": item["documented_in"]}
        for item in commands_detect.documented_emo(ctx.repo, documents, ctx.node_projects())
        if item["operation"] in {"bootstrap", "run", "build", "test"}
    ]
    candidates = commands_detect.documentation_candidates(ctx.repo)
    for source in sorted(linked_sources):
        if source.endswith(".sh"):
            candidates.extend(commands_detect.candidate(operation, ["bash", source], source, "medium")
                              for operation in commands_detect.shell_operations(read_text(ctx.repo / source)))
    for item in candidates:
        if item["operation"] not in ("bootstrap", "build", "test") or item["argv"][0] == "emo":
            continue
        source = item["source"].split(":", 1)[0]
        if commands_detect.local_file(ctx.repo, source, allow_directory=source.endswith("/")) is None:
            continue
        variants = [item["argv"]]
        if source.endswith(".sh") and item["argv"][0] == "bash":
            variants += [["sh", source], ["bash", "./" + source], ["sh", "./" + source]]
            if (ctx.repo / source).stat().st_mode & 0o111:
                variants.append(["./" + source])
        matchers = [_document_matcher(ctx.repo, argv) for argv in variants]
        docs = [name for name, content in documents.items() if any(
            not line.lstrip().startswith("#") and any(matches(name, line) for matches in matchers)
            for line in content.splitlines()
        )]
        # 直接链接真实构建文件也提供可定位入口，正文仍需证实对应操作。
        if source in linked_sources:
            docs.append(readme)
        if docs:
            entries.append({"operation": item["operation"], "command": " ".join(item["argv"]),
                            "source": item["source"], "documented_in": docs})
    for name, content in documents.items():
        for match in re.finditer(r"(?m)^\s*(?:\$\s*)?(go\s+run\s+([\w./-]+))", content):
            source = match[2]
            # 简单 Go 单文件入口；不猜测不存在的文件或动态参数。
            if commands_detect.local_file(ctx.repo, source, allow_directory=True):
                entries.append({"operation": "run", "command": match[1], "source": source,
                                "documented_in": [name]})
    criteria = {
        "setup": any(item["operation"] == "bootstrap" for item in entries),
        "build": any(item["operation"] == "build" for item in entries),
        "run": any(item["operation"] == "run" for item in entries),
        "first_feedback": any(item["operation"] == "test" for item in entries),
    }
    paths = list(dict.fromkeys([readme, *(name for item in entries for name in item["documented_in"]),
                               *(item["source"].split(":", 1)[0] for item in entries)]))
    return ok("已静态检查 README 的命令和直接本地链接。", paths, criteria=criteria,
              entries=entries, execution="not_run",
              scope="README and direct local links; simple declared commands; no execution")


@detector("L2-BASE-CONTEXT-006")
def _l2_readme_clone_to_run(ctx: RepoContext) -> CheckResult:
    readme = next((name for name in ("README.md", "README.rst", "README.txt", "README")
                   if (ctx.repo / name).is_file()), None)
    if not readme:
        return bad("README 不存在。", ["README.md"], missing=["README"])
    content = read_text(ctx.repo / readme)
    candidates = commands_detect.detect_candidates(ctx.repo)
    documented = {operation: [" ".join(item["argv"]) for item in candidates
                              if item["operation"] == operation and _documented_commands(ctx, item["argv"])]
                  for operation in ("bootstrap", "build", "test")}
    criteria = {
        "clone": bool(re.search(r"(?i)git\s+clone", content)),
        "setup": bool(documented["bootstrap"]),
        "build": bool(documented["build"]),
        "run": bool(re.search(r"(?im)^\s*(?:\$\s*)?(?:\./[\w./-]+|mise\s+run\s+\w+|make\s+\w+|go\s+run\s+\S+)", content)),
        "first_feedback": bool(documented["test"]),
    }
    detail = {"criteria": criteria, "documented_commands": documented, "execution": "not_run"}
    paths = [readme, "mise.toml"] if (ctx.repo / "mise.toml").is_file() else [readme]
    missing = [name for name, present in criteria.items() if not present]
    if missing:
        return bad(f"README 开发路径缺少静态可识别步骤：{', '.join(missing)}。", paths,
                   **detail, missing=missing)
    return ok("README 包含 clone、环境准备、运行和首轮测试反馈入口。", paths, **detail)


@detector("L2-BASE-RULES-001")
def _l2_central_rules(ctx: RepoContext) -> CheckResult:
    tracked = ctx.tracked_files()
    centralized = [name for name in tracked if re.match(r"(?:docs/)?rules?/[^/]+\.md$", name, re.I)]
    docs_candidates = [name for name in tracked if name.lower().endswith(".md") and
                       any(token in name.lower() for token in ("rule", "policy", "convention", "规范", "约束"))]
    content_candidates = []
    for name in tracked:
        if not name.lower().endswith((".md", ".yaml", ".yml")) or name.startswith(("docs/rules/", "docs/rule/")):
            continue
        content = read_text(ctx.repo / name)
        if re.search(r"(?i)(?:must not|不得|禁止|必须遵守|coding rules|编码规范)", content):
            content_candidates.append(name)
    return CheckResult("todo", "已枚举集中规则目录及仓库内疑似规范文件；规则是否完整、重复或散落需要语义复核。",
                       list(dict.fromkeys(centralized + docs_candidates + content_candidates)),
                       {"central_rules": centralized, "named_rule_documents": docs_candidates,
                        "other_rule_candidates": content_candidates,
                        "manual_review": "confirm completeness, duplication, and scattering"})


@detector("L2-REQ-MANAGED-001")
def _l2_managed_requirements(ctx: RepoContext) -> CheckResult:
    return _l2_workitems_have_prd(ctx)


def _active_feature_requirements(ctx: RepoContext) -> tuple[list[dict[str, Any]], list[str]]:
    return _feature_requirements(ctx, include_archive=False)


def _workitem_document_paths(
    ctx: RepoContext, *, include_archive: bool
) -> tuple[list[Path], list[Path]]:
    root = ctx.repo / "docs/workitems/active"
    indexes = list(root.glob("feat-*/README.md"))
    requirements = list(root.glob("REQ-*.md"))
    if include_archive:
        archive = ctx.repo / "docs/workitems/archive"
        indexes.extend(archive.glob("**/feat-*/README.md"))
        requirements.extend(archive.glob("**/REQ-*.md"))

    return (
        sorted(path for path in indexes if _workitem_repository_file(ctx, path)),
        sorted(path for path in requirements if _workitem_repository_file(ctx, path)),
    )


def _workitem_repository_file(ctx: RepoContext, path: Path) -> bool:
    try:
        relative = path.relative_to(ctx.repo)
        path.resolve().relative_to(ctx.repo.resolve())
    except ValueError:
        return False
    current = ctx.repo
    for part in relative.parts:
        current = current / part
        if current.is_symlink() or (
            current.resolve() != ctx.repo.resolve()
            and current.is_dir() and (current / ".git").exists()
        ):
            return False
    return path.is_file()


def _feature_requirements(
    ctx: RepoContext, *, include_archive: bool
) -> tuple[list[dict[str, Any]], list[str]]:
    import yaml

    indexes, requirements = _workitem_document_paths(ctx, include_archive=include_archive)
    items: list[dict[str, Any]] = []
    paths: list[str] = []
    for index in indexes:
        content = read_text(index)
        match = re.match(r"\A---\s*\n(.*?)\n---\s*(?:\n|$)", content, re.S)
        metadata: dict[str, Any] = {}
        if match:
            try:
                parsed = yaml.safe_load(match.group(1)) or {}
                metadata = parsed if isinstance(parsed, dict) else {}
            except Exception:
                pass
        folder_id = re.match(r"feat-(\d+)-", index.parent.name)
        work_id = str(metadata.get("work_item_id", ""))
        prd_links = re.findall(r"\[([^\]]*(?:需求|PRD)[^\]]*)\]\(([^)]+)\)", content, re.I)
        for line in content.splitlines():
            contextual = re.match(r"^[^[]*(?:需求|PRD)[^[]*[:：]\s*(\[.*)", line, re.I)
            if contextual:
                prd_links.extend(re.findall(r"\[([^\]]*)\]\(([^)]+)\)", contextual.group(1)))
        local_links = list(dict.fromkeys(
            target for _, target in prd_links if not re.match(r"https?://", target)
        ))
        existing = [target for target in local_links
                    if _workitem_repository_file(ctx, index.parent / target.split("#", 1)[0])]
        relative_index = str(index.relative_to(ctx.repo))
        items.append({
            "path": relative_index,
            "work_item_id": work_id or None,
            "folder_id": folder_id.group(1) if folder_id else None,
            "prd_links": local_links,
            "existing_prd_files": existing,
        })
        paths.append(relative_index)
        paths.extend(str((index.parent / target.split("#", 1)[0]).relative_to(ctx.repo))
                     for target in existing)
    for requirement in requirements:
        content = read_text(requirement)
        match = re.match(r"\A---\s*\n(.*?)\n---\s*(?:\n|$)", content, re.S)
        requirement_id = requirement.stem
        if match:
            try:
                metadata = yaml.safe_load(match.group(1)) or {}
                if isinstance(metadata, dict) and metadata.get("id"):
                    requirement_id = str(metadata["id"])
            except Exception:
                pass
        relative = str(requirement.relative_to(ctx.repo))
        items.append({
            "path": relative,
            "work_item_id": requirement_id,
            "folder_id": requirement_id,
            "prd_links": [relative],
            "existing_prd_files": [relative],
            "object_kind": "requirement",
        })
        paths.append(relative)
    return items, list(dict.fromkeys(paths))


def _legacy_workitem_prd_evidence(ctx: RepoContext) -> CheckResult:
    roots = ["docs/workitems/active", "docs/workitems/archive"]
    items, paths = _feature_requirements(ctx, include_archive=True)
    active_count = sum(item["path"].startswith(roots[0] + "/") for item in items)
    if not items:
        return bad(
            "active 和 archive 中均未发现受管需求对象，无法验证需求 PRD 纳管。",
            roots,
            active_feature_count=0,
            archived_feature_count=0,
            workitem_count=0,
            with_prd_count=0,
            missing_workitems=[],
        )
    labels = {
        item["path"]: (
            item["work_item_id"] if item.get("object_kind") == "requirement"
            else Path(item["path"]).parent.name
        )
        for item in items
    }
    matched = [labels[item["path"]] for item in items if item["existing_prd_files"]]
    missing = [labels[item["path"]] for item in items if not item["existing_prd_files"]]
    detail = {
        "active_feature_count": active_count,
        "archived_feature_count": len(items) - active_count,
        "workitem_count": len(items),
        "with_prd_count": len(matched),
        "matching_workitems": matched,
        "missing_workitems": missing,
        "items": items,
        "scope": "active and archive feat-* workitems or REQ-*.md requirement objects",
    }
    if matched:
        return ok(
            f"active 和 archive 的 {len(items)} 个受管需求对象中有 {len(matched)} 个包含仓库内 PRD。",
            paths,
            **detail,
        )
    return bad("active 和 archive 的受管需求对象中没有可解析的仓库内 PRD。", paths, **detail)


def _document_policy_candidates(ctx: RepoContext, policy: dict[str, Any]) -> list[str]:
    """依清单选择仓库文档，实际读取仍由普通文件与仓库边界检查约束。"""
    patterns = [commands_detect.glob_regex(pattern) for pattern in policy["paths"]]
    excluded = [commands_detect.glob_regex(pattern) for pattern in policy.get("exclude_paths", [])]
    candidates = [name for name in _tracked_markdown(ctx)
                  if any(pattern.match(name) for pattern in patterns)]
    if policy.get("follow_routes"):
        candidates.extend(_routed_documents(ctx))
    return [name for name in dict.fromkeys(candidates)
            if commands_detect.local_file(ctx.repo, name) is not None
            and not any(pattern.match(name) for pattern in excluded)]


def _document_prose(ctx: RepoContext, name: str, *, exclude_blockquotes: bool = False) -> str:
    content = shared_knowledge.markdown_prose(_document_search_text(ctx, name))
    if exclude_blockquotes:
        content = re.sub(r"<blockquote\b[^>]*>.*?</blockquote>", "", content, flags=re.I | re.S)
        content = re.sub(r"(?m)^\s*>.*$", "", content)
    return content


def _document_policy_matches(ctx: RepoContext, policy: dict[str, Any],
                             candidates: list[str], patterns: list[str], *, same_clause: bool = False) -> list[str]:
    matches = _matching_documents(ctx, candidates, patterns)
    if not policy.get("prose_only"):
        return matches
    compiled = [re.compile(pattern, re.I | re.M) for pattern in patterns]
    result = []
    for name in matches:
        prose = _document_prose(ctx, name, exclude_blockquotes=policy.get("exclude_blockquotes", False))
        parts = [prose]
        if same_clause:
            # 平台职责与能力必须同句，不能借用邻句中的平台名。
            parts = [part for part in re.split(r"[。！？；;\n]|(?<=\.)\s+", prose)
                     if not re.search(r"计划|拟接入|待接入|尚未|没有|暂无|未启用|未接入|未提供|未托管|不负责|"
                                      r"未执行|未确认|待确认|未部署|停用|示例|假设|如果|不支持|待核验|"
                                      r"\b(?:TODO|TBD|not|never|disabled|planned|example|will|if)\b", part, re.I)]
        elif policy.get("same_paragraph"):
            # 相邻列表项分别表达约定，避免跨项拼接信号或被无关的否定词排除。
            parts = [part for part in re.split(r"\n[ \t]*\n|\n(?=[ \t]*(?:[-+*]|\d+[.)])[ \t]+)", prose)
                     if not re.search(r"尚无|暂无|没有|未(?:提供|建立|实现|接入|启用|配置)|尚未|待补|计划(?:引入|接入|启用)|"
                                      r"拟接入|待接入|已停用|未覆盖|未开展|仅示例|如已接入|如果|假设|未托管|不支持|"
                                      r"\b(?:TODO|TBD|not yet|disabled|planned|no|not configured|not enabled|not managed|will be|if enabled|not covered)\b", part, re.I)]
        if any(all(pattern.search(part) for pattern in compiled) for part in parts):
            result.append(name)
    return result


@detector("L2-REQ-MANAGED-001-C1")
def _l2_workitems_have_prd(ctx: RepoContext) -> CheckResult:
    """兼容既有 PRD 追溯，其他仓库可复用现有需求与 MR 入口。"""
    legacy = _legacy_workitem_prd_evidence(ctx)
    if legacy.status == "passed":
        return legacy
    catalog = ctx.catalog or load_catalog(distribution.ROOT)
    definition = next(check for check in catalog["checks"] if check["id"] == "L2-REQ-MANAGED-001")
    policy = definition["intent_evidence"]
    candidates = _document_policy_candidates(ctx, policy)
    matches = _document_policy_matches(ctx, policy, candidates, policy["patterns"])
    if matches:
        return ok("存在表达目标、范围与验收的需求材料或协作入口，不要求独立 PRD。",
                  matches, **{**legacy.detail, "matching_documents": matches,
                              "evidence_kind": "intent_and_acceptance_entrypoint",
                              "execution": "not_run", "task_acceptance": "not_evaluated"})
    return bad("未确认需求目标与验收的现有材料或入口；不要求特定 PRD 格式或 workitems 目录。",
               legacy.paths, **{**legacy.detail, "matching_documents": [],
                                "execution": "not_run"})



@detector("L2-DESIGN-ARCH-001")
def _l2_architecture_inventory(ctx: RepoContext) -> CheckResult:
    tracked = ctx.tracked_files()
    architecture = [name for name in tracked if name.startswith(("docs/architecture/", "docs/design/architecture/"))
                    and name.lower().endswith(".md")]
    # 仓库画像与架构说明等价，避免为满足目录假设再写一份内容重复的文档。
    profiles = [name for name in ("docs/agents/repo-profile.md", "docs/agents/context-map.md")
                if (ctx.repo / name).is_file()]
    maps = [name for name in ("README.md", "AGENTS.md") if (ctx.repo / name).is_file() and
            _STRUCTURE_HEADING.search(read_text(ctx.repo / name))]
    if not architecture and not profiles:
        return bad("未发现架构文档或仓库画像说明。", maps)
    return CheckResult("todo", "已发现架构文档和仓库导航材料；模块职责是否清晰、划分是否符合 SOLID 需人工评审。",
                       architecture + profiles + maps, {"architecture_documents": architecture,
                       "repository_profiles": profiles,
                       "repository_maps": maps, "manual_review": "module responsibilities and SOLID"})


@detector("L2-CODE-ENV-003")
def _l2_locked_dependencies(ctx: RepoContext) -> CheckResult:
    if _pnpm_results(ctx):
        return _combine(ctx, *(DETECTORS[f"L2-CODE-ENV-003-C{i}"] for i in (1, 2, 3)))
    tracked = ctx.tracked_files()
    modules = [name for name in tracked if Path(name).name == "go.mod"]
    missing = [str(Path(name).parent / "go.sum") if str(Path(name).parent) != "." else "go.sum"
               for name in modules if not (ctx.repo / Path(name).parent / "go.sum").is_file()]
    ci = commands_detect.detect_ci_files(ctx.repo)
    go_ci, parsed, errors = [], [], []
    try:
        import yaml
    except ImportError:
        yaml = None
    for relative in ci:
        if yaml is None:
            errors.append({"path": relative, "reason": "PyYAML unavailable"})
            continue
        try:
            document = yaml.safe_load(read_text(ctx.repo / relative))
        except Exception as error:
            errors.append({"path": relative, "reason": type(error).__name__})
            continue
        parsed.append(relative)
        templates = _pipeline_field_values(document, "template")
        if "go" in templates or _pipeline_strings(document):
            go_ci.append(relative)
    detail = {"go_modules": modules, "missing_lockfiles": missing, "ci_configs": ci,
              "parsed_ci": parsed, "go_ci_candidates": go_ci, "parse_errors": errors}
    if not modules:
        return CheckResult("unknown", "当前 detector 仅支持 Go 模块，未发现 go.mod。", ci, detail)
    if missing:
        return bad(f"以下 Go 模块缺少 go.sum：{', '.join(missing)}。", modules + missing, **detail)
    if not go_ci:
        return CheckResult("todo", "Go 模块均有 go.sum；尚未识别可与仓库锁文件关联的 CI Go 依赖配置。",
                           modules + ci, **detail)
    return ok("所有发现的 Go 模块均有 go.sum，托管 CI 配置可见；依赖安装未执行。",
              modules + go_ci, **detail)


@detector("L2-CODE-ENV-004")
def _l2_toolchain_alignment(ctx: RepoContext) -> CheckResult:
    local, ci, parsed, errors = {}, {}, [], []
    mise = ctx.repo / "mise.toml"
    if mise.is_file():
        try:
            import tomllib
            tools = tomllib.loads(read_text(mise)).get("tools", {})
            if isinstance(tools, dict) and "go" in tools:
                local["go"] = str(tools["go"])
        except Exception as error:
            errors.append({"path": "mise.toml", "reason": type(error).__name__})
    version_file = next((name for name in (".go-version", ".tool-versions") if (ctx.repo / name).is_file()), None)
    if version_file:
        line = read_text(ctx.repo / version_file).strip().splitlines()
        if line:
            value = line[0].split()[-1]
            if version_file == ".go-version" or line[0].startswith("golang "):
                local["go"] = value
    configs = commands_detect.detect_ci_files(ctx.repo)
    try:
        import yaml
    except ImportError:
        yaml = None
    for relative in configs:
        if yaml is None:
            errors.append({"path": relative, "reason": "PyYAML unavailable"})
            continue
        try:
            document = yaml.safe_load(read_text(ctx.repo / relative))
        except Exception as error:
            errors.append({"path": relative, "reason": type(error).__name__})
            continue
        parsed.append(relative)
        for value in _pipeline_field_values(document, "go_version"):
            ci[relative] = str(value)
    detail = {"local_versions": local, "ci_versions": ci, "ci_configs": configs,
              "parsed_ci": parsed, "parse_errors": errors}
    if not local or not ci:
        return CheckResult("todo", "未能同时识别本地与托管 CI 的工具链版本 pin。", configs + ([version_file] if version_file else []), detail)
    mismatches = {path: version for path, version in ci.items()
                  if not _version_compatible(local.get("go", ""), version)}
    if mismatches:
        return bad("本地与 CI Go 版本主次版本不一致。", configs + (["mise.toml"] if mise.is_file() else []),
                   **detail, mismatches=mismatches)
    exact = all(_version_tuple(local["go"]) == _version_tuple(value) for value in ci.values())
    if not exact:
        return CheckResult("todo", "本地与 CI 的 Go 主次版本一致，但 pin 精度不同，无法证明补丁版本一致。",
                           configs + ["mise.toml"], detail)
    return ok("本地与托管 CI 的 Go 完整版本 pin 一致。", configs + ["mise.toml"], **detail)


def _version_tuple(value: str) -> tuple[int, ...]:
    match = re.search(r"\d+(?:\.\d+){0,2}", value)
    return tuple(int(part) for part in match.group(0).split(".")) if match else ()


def _version_compatible(left: str, right: str) -> bool:
    a, b = _version_tuple(left), _version_tuple(right)
    return len(a) >= 2 and len(b) >= 2 and a[:2] == b[:2]


def _test_environment_documents(ctx: RepoContext) -> tuple[list[str], dict[str, str], dict[str, str]]:
    catalog = ctx.catalog or load_catalog(distribution.ROOT)
    check = next(item for item in catalog["checks"] if item["id"] == "L2-TEST-EXEC-001")
    evidence_definition = next(item["evidence"] for item in check["criteria"] if item["id"] == "C1")
    candidates, errors = ctx.document_candidates(
        evidence_definition["paths"], environment=True)
    valid: list[str] = []
    invalid: dict[str, str] = {}
    for relative in candidates:
        content = ctx.document_text(relative)
        try:
            if content.startswith("---"):
                metadata, _ = knowledge._frontmatter(content, relative)
                if knowledge._native_kind(metadata, relative) is None:
                    raise knowledge.KnowledgeError(f"{relative}: 已声明的知识文档元数据不完整")
            else:
                prose = shared_knowledge.markdown_prose(content)
                patterns = evidence_definition.get("plain_patterns", [])
                if not patterns or not all(re.search(pattern, prose, re.I) for pattern in patterns):
                    raise knowledge.KnowledgeError(f"{relative}: 缺少测试环境及准备条件说明")
            evidence = _repository_document_evidence(
                ctx, evidence_definition, [relative],
            )
            if evidence["status"] != "passed":
                raise knowledge.KnowledgeError(evidence["detail"]["invalid_documents"][relative])
        except knowledge.KnowledgeError as error:
            invalid[relative] = str(error)
            continue
        valid.append(relative)
    return valid, invalid, errors


@detector("L2-TEST-EXEC-001-C1")
def _l2_test_environment_document(ctx: RepoContext) -> CheckResult:
    valid, invalid, errors = _test_environment_documents(ctx)
    paths = valid + list(invalid)
    detail = {
        "environment_documents": valid,
        "invalid_documents": invalid,
        "locations": list(shared_knowledge.ENVIRONMENT_PATTERNS),
        "reference_entrypoints": ["README.md", "AGENTS.md", "环境目录内的 Markdown"],
        "metadata_contract": "optional; validate when declared",
        "source_errors": errors,
    }
    if ctx._evidence_sources is None and ctx._environment_discovery:
        detail["reference_chains"] = ctx._environment_discovery[2]
    if valid:
        return ok("发现测试环境说明文档，未执行环境验证。",
                  paths, **detail)
    if errors:
        return CheckResult("unknown", "指定文档证据来源读取失败。", list(errors),
                           detail)
    if invalid:
        return bad("未确认测试环境说明或已声明的文档元数据无效。",
                   paths, **detail)
    return bad("未从已有环境目录或 README 引用中发现有效的环境说明文档。",
               ["README.md", "docs/environments"], **detail)


@detector("L2-TEST-EXEC-001-C2")
def _l2_test_environment_entrypoint(ctx: RepoContext) -> CheckResult:
    candidates = [
        item for item in commands_detect.detect_candidates(ctx.repo)
        if item["operation"] == "test"
    ]
    entries = []
    missing_sources = []
    for item in candidates:
        source = item["source"].split(":", 1)[0]
        exists = (ctx.repo / source).exists()
        if not exists:
            missing_sources.append(source)
        entries.append({
            "command": commands_detect.command_text(item["argv"]),
            "source": item["source"],
            "source_exists": exists,
            "documented_in": _documented_commands(ctx, item["argv"]),
        })
    paths = list(dict.fromkeys(item["source"].split(":", 1)[0] for item in candidates))
    detail = {
        "test_entrypoints": entries,
        "missing_sources": list(dict.fromkeys(missing_sources)),
        "execution": "not_run",
    }
    if not candidates:
        return bad("未从仓库任务或构建配置中解析到测试环境执行入口。",
                   ["Makefile", "mise.toml", "package.json", "pyproject.toml"], **detail)
    if missing_sources:
        return bad(f"测试入口来源不存在：{', '.join(detail['missing_sources'])}。",
                   paths, **detail)
    return ok("测试环境执行入口可从仓库任务或构建配置中解析，且来源文件存在；本次未执行测试。",
              paths, **detail)


@detector("L2-TEST-EXEC-001")
def _l2_test_environment(ctx: RepoContext) -> CheckResult:
    return _combine(ctx, _l2_test_environment_document, _l2_test_environment_entrypoint)


@detector("L2-BASE-CONTEXT-004")
def _l2_readme_structure(ctx: RepoContext) -> CheckResult:
    for name in ("README.md", "README.rst", "README.txt", "README"):
        path = ctx.repo / name
        if not path.is_file():
            continue
        content = read_text(path)
        matching = [(title, body.strip()) for title, body in _markdown_sections(content)
                    if _STRUCTURE_HEADING.search(title)]
        if any(body for _, body in matching):
            return ok(f"{name} 包含仓库结构说明。", [name], headings=[title for title, _ in matching],
                      entries=_structure_paths(content))
        if _structure_paths(content):
            return CheckResult("unknown", f"{name} 中发现路径，但无法确认其是否构成仓库结构说明。",
                               [name], {"entries": _structure_paths(content)})
        return bad(f"{name} 未发现仓库结构说明。", [name])
    return bad("README 不存在。", ["README.md"])


def _gitlink_paths(repo: Path) -> tuple[list[str], str | None]:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--stage", "-z"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return [], str(error)
    if result.returncode != 0:
        return [], result.stderr.decode("utf-8", errors="replace").strip() or f"git exited {result.returncode}"
    gitlinks = []
    for record in result.stdout.split(b"\0"):
        header, separator, path = record.partition(b"\t")
        if separator and header.startswith(b"160000 "):
            gitlinks.append(path.decode("utf-8", errors="replace"))
    return gitlinks, None


@detector("L2-BASE-CONTEXT-005")
def _l2_submodule_init(ctx: RepoContext) -> CheckResult:
    submodules = commands_detect.detect_submodules(ctx.repo)
    if not submodules:
        return CheckResult("not_applicable", "仓库未声明 Git submodule。")
    documented = []
    for relative in ctx.tracked_files():
        path = Path(relative)
        if path.suffix.lower() not in {".md", ".rst", ".txt", ".sh"} and path.name.lower() not in {
            "makefile", "gnu makefile"
        }:
            continue
        content = read_text(ctx.repo / relative)
        if re.search(r"(?i)(git\s+submodule\s+(?:update[^\n]*--init|init)|git\s+clone[^\n]*--recurse-submodules)", content):
            documented.append(relative)
    if documented:
        return ok("仓库文档包含 submodule 初始化指引。", documented)
    return bad("存在 Git submodule，但仓库文档未发现初始化指引。", [".gitmodules"])


def _command_pattern(argv: list[str]) -> re.Pattern[str]:
    parts = r"\s+".join(re.escape(part) for part in argv)
    end = r"(?![\w./:-])" if argv[:1] == ["pnpm"] else r"(?![\w./-])"
    return re.compile(r"(?<![\w./-])" + parts + end)


def _document_matcher(repo: Path, argv: list[str]) -> Callable[[str, str], bool]:
    """pnpm 脚本按所属包和完整名称匹配，避免将 lint:fix 算作 lint。"""
    pattern = _command_pattern(argv)
    if argv[:1] != ["pnpm"] or argv == ["pnpm", "install"]:
        return lambda name, text: bool(pattern.search(text))

    def matches(name: str, text: str) -> bool:
        if "pnpm" not in text or not pattern.search(text):
            return False
        # 根包命令不能借用子包开发说明里的同名脚本。
        if any((repo / parent / "package.json").is_file() for parent in Path(name).parents if parent.parts):
            return False
        for code in commands_detect.documented_commands(text):
            if "pnpm" not in code:
                continue
            for command in _check_segments(code.strip().removeprefix("$ ")):
                if command.startswith("cd "):
                    break
                if pattern.search(command):
                    return True
        return False

    return matches


def _routed_documents(ctx: RepoContext) -> list[str]:
    """沿根入口的实际本地 Markdown 引用发现知识，不依赖约定目录名。"""
    if ctx._routed is not None:
        return ctx._routed
    pending = ["AGENTS.md", "README.md"]
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen or commands_detect.local_file(ctx.repo, name) is None:
            continue
        seen.add(name)
        content = shared_knowledge.markdown_blocks(_document_search_text(ctx, name))
        references = shared_knowledge.markdown_links(content)
        # 行内代码路径按仓库根解析； Markdown 链接按所在文档目录解析。
        references = [(target, Path(name).parent) for target in references]
        references += [(target, Path()) for target in
                       re.findall(r"`([A-Za-z0-9_./-]+\.md)`", content)]
        for target, parent in references:
            try:
                parsed = urlsplit(target)
                if parsed.scheme or parsed.netloc or not parsed.path.lower().endswith(".md"):
                    continue
                if parsed.path.startswith("/") or "\\" in parsed.path:
                    continue
                relative = posixpath.normpath((parent / unquote(parsed.path)).as_posix())
            except (ValueError, OSError):
                continue
            if commands_detect.local_file(ctx.repo, relative) is not None and relative not in seen:
                pending.append(relative)
    ctx._routed = sorted(seen - {"AGENTS.md", "README.md"})
    return ctx._routed


def _emo_entries(ctx: RepoContext) -> list[dict]:
    if ctx._emo_entries is None:
        docs = {}
        if commands_detect.emo_source(ctx.repo, ctx.node_projects().get(".", {})):
            for name in sorted({"README.md", "AGENTS.md", *_routed_documents(ctx)}):
                # 只接受根 AGENTS 的单跳仓内相对别名，引用链不扩展到符号链接。
                path = ctx.repo / name
                if name == "AGENTS.md" and path.is_symlink():
                    target = path.readlink()
                    if target.is_absolute() or target.suffix.lower() != ".md":
                        continue
                    name = target.as_posix()
                local = commands_detect.local_file(ctx.repo, name)
                if local and local.stat().st_size <= 256 * 1024:
                    docs[name] = read_text(local)
        ctx._emo_entries = commands_detect.documented_emo(ctx.repo, docs, ctx.node_projects())
    return ctx._emo_entries


def _documented_commands(ctx: RepoContext, argv: list[str], verification: bool = False) -> list[str]:
    shell_script = (
        len(argv) >= 2 and argv[0] in ("sh", "bash") and argv[1].endswith(".sh")
        or bool(argv) and argv[0].startswith("./") and argv[0].endswith(".sh")
    )
    if shell_script and not verification:
        if ctx._shell_documentation is None:
            ctx._shell_documentation = {}
            for item in commands_detect.detect_shell(ctx.repo):
                ctx._shell_documentation.setdefault(tuple(item["argv"]), set()).update(
                    item.get("documented_in", [])
                )
        return sorted(ctx._shell_documentation.get(tuple(argv), set()))
    if not verification and (argv[:1] == ["go"] or
                             len(argv) >= 2 and argv[0] in ("sh", "bash") and argv[1] == "-c"):
        if ctx._go_documentation is None:
            ctx._go_documentation = {}
            for item in commands_detect.detect_go(ctx.repo, ctx._go_documentation_issues):
                ctx._go_documentation.setdefault(tuple(item["argv"]), set()).update(
                    item.get("documented_in", [])
                )
        documents = sorted(ctx._go_documentation.get(tuple(argv), set()))
        go_wrapper = (len(argv) == 3 and argv[:2] == ["sh", "-c"]
                      and re.match(r"^cd .+ && go ", argv[2]))
        if documents or go_wrapper or argv[:1] == ["go"]:
            return documents
    documented = _document_matcher(ctx.repo, argv)
    found = []
    verification_heading = re.compile(r"(?i)(verify|verification|验证|交付验证|验证指南)")
    verification_line = re.compile(r"(?i)(verify|verification|验证命令|全量验证|验证入口)")
    for name in sorted({"AGENTS.md", "README.md"} | set(_routed_documents(ctx))):
        path = ctx.repo / name
        if not path.is_file():
            continue
        content = read_text(path)
        if not verification:
            if documented(name, content):
                found.append(name)
            continue
        sections = _markdown_sections(content)
        if any(verification_heading.search(title) and documented(name, body) for title, body in sections):
            found.append(name)
            continue
        if any(verification_line.search(line) and documented(name, line) for line in content.splitlines()):
            found.append(name)
    return found


@detector("L2-CODE-ENV-001")
def _l2_development_entrypoints(ctx: RepoContext) -> CheckResult:
    """验证五类工程入口在仓库配置中存在，并在 README/AGENTS 中有明确用法。"""
    operations = ("bootstrap", "build", "lint", "test", "verify")
    candidates = [item for item in commands_detect.documentation_candidates(ctx.repo) if item["argv"][0] != "emo"]
    _documented_commands(ctx, ["go", "test"])
    entries: dict[str, list[dict[str, Any]]] = {name: [] for name in operations}
    if ctx._build_entrypoints is None:
        ctx._build_entrypoints = commands_detect.build_entrypoints(ctx.repo)
    entries["build"] = list(ctx._build_entrypoints[0])
    for item in [*candidates, *_emo_entries(ctx)]:
        operation = item["operation"]
        is_emo = item["argv"][0] == "emo"
        if operation not in entries or (operation == "build" and not is_emo):
            continue
        docs = item["documented_in"] if is_emo else _documented_commands(
            ctx, item["argv"], verification=(operation == "verify"))
        if docs:
            entries[operation].append({
                "command": commands_detect.command_text(item["argv"]), "source": item["source"],
                "documented_in": docs, "confidence": item.get("confidence", "medium"),
            })

    # A documented full-verification command may intentionally be the repository's test aggregate.
    for item in candidates:
        if item["operation"] != "test" or not re.search(r"mise\.toml:tasks\..+", item["source"]):
            continue
        docs = _documented_commands(ctx, item["argv"], verification=True)
        if docs:
            entries["verify"].append({
                "command": " ".join(item["argv"]), "source": item["source"], "documented_in": docs,
                "declared_as": "test aggregate explicitly described as full verification",
            })

    # Remove duplicate command/source evidence while preserving the repository's declaration order.
    for operation, evidence in entries.items():
        deduped = {}
        for item in evidence:
            deduped[(item["command"], item["source"])] = item
        entries[operation] = list(deduped.values())

    missing = [name for name in operations if not entries[name]]
    paths = [name for name in ("AGENTS.md", "README.md", "Makefile", "mise.toml", "package.json",
                               "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml", "build.gradle")
             if (ctx.repo / name).is_file()]
    detail = {"entrypoints": entries, "missing": missing, "execution": "not_run",
              "documentation_issues": ctx._go_documentation_issues,
              "method": "configuration target and documented command cross-check"}
    if missing:
        return bad(f"缺少可从仓库配置解析且在 README/AGENTS 中说明的入口：{', '.join(missing)}。",
                   paths, **detail)
    return ok("初始化、构建、Lint、测试和验证入口均能关联到仓库配置并在 README/AGENTS 中找到说明；本次未执行命令。",
              paths, **detail)


def _l2_entrypoint_criterion(ctx: RepoContext, operation: str, label: str) -> CheckResult:
    outcome = _l2_development_entrypoints(ctx)
    evidence = outcome.detail.get("entrypoints", {}).get(operation, [])
    issues = [item for item in ctx._go_documentation_issues if item["operation"] == operation]
    scope = ctx._build_entrypoints[1] if operation == "build" and ctx._build_entrypoints else {}
    if evidence:
        paths = list(dict.fromkeys([
            *outcome.paths, *(item["source"].split(":", 1)[0] for item in evidence),
            *(name for item in evidence for name in item["documented_in"]),
        ]))
        return ok(f"{label}入口可从仓库配置解析，并在仓库开发文档中找到说明。",
                  paths, entrypoints=evidence, execution="not_run", scope=scope,
                  documentation_issues=issues)
    if issues:
        return CheckResult("unknown", f"{label}入口的文档范围无法静态解析。",
                           list(dict.fromkeys(outcome.paths + [item["source"] for item in issues])),
                           {"entrypoints": evidence, "execution": "not_run", "scope": scope,
                            "documentation_issues": issues})
    if operation == "build" and (scope.get("limits") or any(
            module["status"] != "checked_out" for module in scope.get("submodules", []))):
        return CheckResult("unknown", "构建入口的文档或 submodule 读取范围不完整，无法判定不存在入口。",
                           list(dict.fromkeys(outcome.paths + ([".gitmodules"] if (ctx.repo / ".gitmodules").is_file() else []))),
                           {"entrypoints": evidence, "execution": "not_run", "scope": scope})
    if operation in {"test", "verify"}:
        aliases = commands_detect.ALIASES[operation] if operation == "test" else ("verify", "ci", "validate")
        scripts = [f"{(Path(directory) / 'package.json').as_posix()}:scripts.{name}"
                   for directory, package in ctx.node_projects().items()
                   for name in commands_detect.node_scripts(package) if name in aliases]
        if scripts:
            return bad(f"发现 {len(scripts)} 个{label}脚本，但未在开发文档中匹配到对应的调用命令。",
                       list(dict.fromkeys(outcome.paths + [s.split(':', 1)[0] for s in scripts])),
                       entrypoints=[], script_sources=scripts, execution="not_run", scope=scope)
    return bad(f"未找到可从仓库配置解析且在仓库开发文档中说明的{label}入口。",
               outcome.paths, entrypoints=evidence, execution="not_run", scope=scope,
               documentation_issues=issues)


@detector("L2-CODE-ENV-001-C1")
def _l2_bootstrap_entrypoint(ctx: RepoContext) -> CheckResult:
    return _l2_entrypoint_criterion(ctx, "bootstrap", "初始化")


@detector("L2-CODE-ENV-001-C2")
def _l2_build_entrypoint(ctx: RepoContext) -> CheckResult:
    return _l2_entrypoint_criterion(ctx, "build", "构建")


def _local_script_body(ctx: RepoContext, command: str, checks: str) -> str:
    """只读仓内可执行文件，排除 heredoc 中的用法示例。"""
    if "\0" in command or not any(_check_segments(command)):
        return ""
    if re.search(rf"(?:^| )--checks(?:[= ](?!{checks}(?: |$))|$)", command):
        return ""
    script = commands_detect.local_file(ctx.repo, command.split()[0])
    if not script or not script.stat().st_mode & 0o111:
        return ""
    return re.sub(r"(?ms)^[^\n]*<<-?[ \t]*['\"]?(\w+)['\"]?[ \t]*\n.*?^\t*\1[ \t]*$", "", read_text(script))


def _emo_lint_coverage(script: str, targets: set[str]) -> set[str]:
    """只认直接调用和静态追加的 --filter 数组。"""
    filters: dict[str, set[str]] = {}
    covered = set()
    for line in script.splitlines():
        for cmd in _shell_segments(line):
            assignment = re.fullmatch(r"(\w+)(\+?)=\((?:--filter[= ](\S+))?\)", cmd)
            if not assignment:
                continue
            name, append, workspace = assignment.groups()
            if not append:
                filters[name] = set()
            if workspace:
                filters.setdefault(name, set()).add(workspace)
        for cmd in _check_segments(line):
            invocation = cmd.partition(" -- ")[0]
            if invocation == "emo run lint":
                return targets
            if match := re.fullmatch(r"emo run lint --filter[= ](\S+)", invocation):
                covered.add(match[1])
            if match := re.fullmatch(r"emo run lint \$\{(\w+)\[@\]\}", invocation):
                covered.update(filters.get(match[1], ()))
    return covered


def _documented_manifest_script(ctx: RepoContext, operation: str) -> tuple[dict, dict] | None:
    """仅用于入口取证，不将自定义清单注册为可执行命令。"""
    if not ctx.manifest_relative:
        return None
    path = commands_detect.local_file(ctx.repo, ctx.manifest_relative)
    if not path:
        return None
    try:
        manifest = ctx.manifest or _load_yaml_mapping(path, "Manifest")
        argv = manifest["commands"][operation]["argv"]
    except (CatalogError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\0" not in a for a in argv):
        return None
    if not argv[0].startswith("./"):
        return None
    docs = [doc for doc in ("AGENTS.md", "README.md")
            if any(cmd.split() == argv for cmd in commands_detect.documented_commands(ctx.document_text(doc)))]
    if not docs:
        return None
    return manifest, {"command": commands_detect.command_text(argv), "source": Path(argv[0]).as_posix(),
                      "documented_in": docs, "confidence": "medium"}


def _manifest_emo_lint(ctx: RepoContext) -> CheckResult | None:
    declared = _documented_manifest_script(ctx, "lint")
    if not declared or not commands_detect.emo_source(ctx.repo, ctx.node_projects().get(".", {})):
        return None
    manifest, entry = declared
    scopes = manifest.get("change_scopes")
    if not isinstance(scopes, (dict, list)):
        return None
    targets = {name for scope in (scopes.values() if isinstance(scopes, dict) else scopes)
               if isinstance(scope, dict) and isinstance(scope.get("workspaces"), list)
               for name in scope["workspaces"] if isinstance(name, str) and name}
    covered = _emo_lint_coverage(_local_script_body(ctx, entry["command"], "lint"), targets)
    if not targets or not covered:
        return None

    paths = [ctx.manifest_relative, entry["source"], *entry["documented_in"]]
    missing = targets.copy()
    lint = re.compile(r"^(?:\S*/)?(?:edenx lint|eslint|oxlint|stylelint|biome (?:lint|check))(?: |$)")
    for directory, package in ctx.node_projects().items():
        name = package.get("name")
        if not isinstance(name, str) or name not in targets or directory == ".":
            continue
        paths.append(str(Path(directory) / "package.json"))
        body = commands_detect.node_scripts(package).get("lint", "")
        # 环境变量赋值中的命令替换可能带空格，例如 TMPDIR=$(mktemp -d)。
        body = re.sub(r"^\s*(?:\w+=\$\([^()\n]*\)\s+)+", "", body)
        if name in covered and any(lint.match(cmd) for cmd in _check_segments(body)):
            missing.discard(name)
    if missing:
        return bad(f"未确认以下工作区的 Lint 调用：{', '.join(sorted(missing))}。",
                   paths, entrypoints=[], execution="not_run")
    entry["workspaces"] = sorted(targets)
    return ok("开发文档、Manifest 和验证脚本均指向已声明工作区的 Lint 入口。",
              paths, entrypoints=[entry], execution="not_run")


@detector("L2-CODE-ENV-001-C3")
def _l2_lint_entrypoint(ctx: RepoContext) -> CheckResult:
    return _manifest_emo_lint(ctx) or _l2_entrypoint_criterion(ctx, "lint", "Lint")


@detector("L2-CODE-ENV-001-C4")
def _l2_test_entrypoint(ctx: RepoContext) -> CheckResult:
    return _l2_entrypoint_criterion(ctx, "test", "测试")


@detector("L2-CODE-ENV-001-C5")
def _l2_verify_entrypoint(ctx: RepoContext) -> CheckResult:
    result = _l2_entrypoint_criterion(ctx, "verify", "验证")
    entries = result.detail.get("entrypoints", [])
    if entries and all(item["source"] == "package.json:scripts.verify" for item in entries):
        # 保留已有的包命令入口，只跟踪一层直接转发，避免别名掩盖失效脚本。
        body = commands_detect.node_scripts(ctx.node_projects().get(".", {})).get("verify", "")
        commands = [cmd for cmd in _check_segments(body) if not re.match(r"^(?:set|cd|exit|return)(?: |$)", cmd)]
        if not commands:
            return bad("根包 verify 脚本没有有效命令。", result.paths, entrypoints=[], execution="not_run")
        if len(commands) != 1 or not commands[0].startswith("./"):
            return result
        command = commands[0]
        result.paths.append(Path(command.split()[0]).as_posix())
    elif not entries and (declared := _documented_manifest_script(ctx, "verify")):
        _, entry = declared
        paths = [ctx.manifest_relative, entry["source"], *entry["documented_in"]]
        command = entry["command"]
        result = ok("开发文档和 Manifest 声明了相同的验证入口。", paths,
                    entrypoints=[entry], execution="not_run")
    else:
        return result
    body = _local_script_body(ctx, command, "all")
    if not body:
        return bad("验证脚本缺失、不可执行或参数不匹配。", result.paths, entrypoints=[], execution="not_run")
    verify = re.compile(r"^(?:make|mise run|mvn|(?:npm|pnpm|yarn|emo)(?: run)?) (?:check|verify|validate)(?: |$)")
    commands = (cmd for line in body.splitlines() for cmd in _check_segments(line))
    if any(verify.match(cmd) or "test" in commands_detect.shell_operations(cmd) for cmd in commands):
        return result
    return bad("验证脚本中未发现测试或验证命令。", result.paths, entrypoints=[], execution="not_run")


def _pipeline_strings(value: Any, key: str = "") -> list[str]:
    if isinstance(value, dict):
        return [line for child_key, child in value.items()
                for line in _pipeline_strings(child, str(child_key).lower())]
    if isinstance(value, list):
        return [line for child in value for line in _pipeline_strings(child, key)]
    if isinstance(value, str) and key in {"commands", "command", "script", "run"}:
        return [value]
    return []


def _pipeline_field_values(value: Any, field_name: str) -> list[str]:
    if isinstance(value, dict):
        return [item for key, child in value.items()
                for item in (_pipeline_field_values(child, field_name) if str(key).lower() != field_name
                             else _pipeline_scalar_values(child))]
    if isinstance(value, list):
        return [item for child in value for item in _pipeline_field_values(child, field_name)]
    return []


def _pipeline_scalar_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for child in value for item in _pipeline_scalar_values(child)]
    return []


@detector("L2-CODE-MERGE-001")
def _l2_merge_protection(ctx: RepoContext) -> CheckResult:
    """提取仓库内 CI 证据；托管平台分支保护和审批保持待核验。"""
    ci = commands_detect.classify_ci_files(ctx.repo)
    files = ci["executed"]
    parsed, templates, command_matches, parse_errors = [], [], [], []
    command_candidates = commands_detect.detect_candidates(ctx.repo)
    try:
        import yaml
    except ImportError:
        yaml = None
    for relative in files:
        content = read_text(ctx.repo / relative)
        if yaml is None:
            parse_errors.append({"path": relative, "reason": "PyYAML unavailable"})
            continue
        try:
            document = yaml.safe_load(content)
        except Exception as error:  # noqa: BLE001 - 单个 CI 文件无法解析时保留其他证据
            parse_errors.append({"path": relative, "reason": type(error).__name__})
            continue
        parsed.append(relative)
        templates.extend({"path": relative, "template": value}
                         for value in _pipeline_field_values(document, "template"))
        for line in _pipeline_strings(document):
            for candidate in command_candidates:
                rendered = " ".join(candidate["argv"])
                if rendered and _command_pattern(candidate["argv"]).search(line):
                    command_matches.append({"path": relative, "command": rendered,
                                            "source": candidate["source"]})
    detail = {
        "repository_ci": {
            "hosting_platform_hint": ci["platform"], "files": files, "parsed_files": parsed,
            "templates": templates, "command_matches": command_matches, "parse_errors": parse_errors,
        },
        "platform_checks": {
            "protected_default_branch": "requires hosting-platform settings",
            "direct_push_blocked": "requires hosting-platform settings",
            "required_ci_before_merge": "requires hosting-platform settings",
            "approval_required": "requires hosting-platform settings",
        },
    }
    if files:
        observed = f"仓库内发现 {len(files)} 个托管平台会执行的 CI 配置，其中 {len(parsed)} 个可解析。"
    else:
        observed = "仓库内未发现可识别的 CI 配置；平台外配置仍需到托管平台核验。"
    return CheckResult(
        "todo",
        observed + "分支保护、禁止直推、必需 CI 和审批要求需查询 Codebase 设置，仓库文件不能证明其已启用。",
        files, detail,
    )


# --- 求值与评级 -------------------------------------------------------------

def evaluate(ctx: RepoContext, catalog: dict[str, Any]) -> list[dict[str, Any]]:
    ctx.catalog = catalog
    scoped = checks_for_mode(catalog, ctx.mode)
    # 快照检查要比对其余检查的结果指纹，因此必须最后求值。
    ordered = [check for check in scoped if check["id"] != "CHK-NAV-004"]
    ordered += [check for check in scoped if check["id"] == "CHK-NAV-004"]
    try:
        return _evaluate_ordered(ctx, ordered)
    finally:
        _SNAPSHOT_RESULTS.pop(id(ctx), None)


def _evaluate_ordered(ctx: RepoContext, ordered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    waived = disabled_checks(ctx.config, ctx.graph(), ctx.manifest) if ctx.config.get("disabled_checks") else {}
    results: list[dict[str, Any]] = []
    for check in ordered:
        entry = {
            "id": check["id"], "title": check["title"], "level": check["level"],
            "category": check["category"], "stage": check.get("stage"), "dimension": check.get("dimension"),
            "detection_method": check.get("detection_method", "unspecified"),
            "assessment_scope": check.get("assessment_scope", "repository"),
            "required": check.get("required", False),
            "severity": check["severity"], "fix": check["fix"],
            "configuration_source": check.get("configuration_source", "central"),
        }
        if check.get("skip"):
            criteria = [{
                "id": criterion["id"],
                "text": criterion["text"],
                "level": check["level"],
                "configuration_source": check.get("configuration_source", "central"),
                "status": "skipped",
                "participates": False,
                "observation": "父检查项被配置为跳过，该细则不参与检测。",
                "paths": [],
                "detail": {"configured_skip": True},
            } for criterion in check.get("criteria", [])]
            results.append({
                **entry,
                "status": "skipped",
                "participates": False,
                "observation": "检查项被配置为跳过，不参与检测和评分。",
                "paths": [],
                "detail": {"configured_skip": True},
                "criteria": criteria,
                "criteria_summary": {
                    "passed": [],
                    "failed": [],
                    "todo": [],
                    "skipped": [criterion["id"] for criterion in criteria],
                },
            })
            continue
        if check.get("criteria"):
            criteria = [_evaluate_criterion(ctx, check, criterion) for criterion in check["criteria"]]
            if ctx.review and (ctx.catalog.get("assessment") or {}).get("id") == "base":
                criteria = [ai_review.apply(ctx.review, check["id"], item) for item in criteria]
            active = [item for item in criteria if item.get("participates", True) and item["status"] not in {"todo", "skipped", "not_applicable"}]
            failed = [item for item in active if item["status"] == "failed"]
            passed = [item for item in active if item["status"] == "passed"]
            todo = [item for item in criteria if item["status"] == "todo"]
            skipped = [item for item in criteria if item["status"] == "skipped"]
            unknown = [item for item in active if item["status"] == "unknown"]
            not_applicable = [item for item in criteria if item["status"] == "not_applicable"]
            strategy = check.get("aggregation", "all")
            conclusive = active
            if strategy == "any":
                status = ("passed" if passed else "failed" if failed else "unknown" if unknown else
                          "not_applicable" if not_applicable and not conclusive else "skipped" if skipped and not conclusive else "todo")
            else:
                status = ("failed" if failed else "unknown" if unknown else
                          "not_applicable" if not_applicable and not conclusive else "skipped" if skipped and not conclusive else
                          "passed" if conclusive else "todo")
            supplementary = [item for item in criteria if item.get("assessment_scope") == "supplementary"]
            if check.get("assessment_scope") == "supplementary":
                diagnostics = [item for item in criteria if item["status"] not in {"todo", "skipped", "not_applicable"}]
                status = ("failed" if any(item["status"] == "failed" for item in diagnostics) else
                          "unknown" if any(item["status"] == "unknown" for item in diagnostics) else
                          "passed" if diagnostics else "not_applicable" if not_applicable else "skipped" if skipped else "todo")
            summary = {
                "passed": [item["id"] for item in passed],
                "failed": [item["id"] for item in failed],
                "todo": [item["id"] for item in todo],
                "skipped": [item["id"] for item in skipped],
                **({"unknown": [item["id"] for item in unknown]} if unknown else {}),
                **({"not_applicable": [item["id"] for item in not_applicable]} if not_applicable else {}),
            }
            observation = (
                f"纳入检测 {len(active)} 项：已验证 {len(passed)} 项，失败 {len(failed)} 项，"
                f"待核验 {len(unknown)} 项仍参与评分；不适用 {len(not_applicable)} 项、"
                f"暂不检测 {len(todo)} 项、配置跳过 {len(skipped)} 项不参与检测。"
            )
            if supplementary:
                observation += f" 补充评估 {len(supplementary)} 项保留结果，不参与仓库授级；不代表发布准出或审计合规通过。"
            results.append({
                **entry,
                "status": status,
                "participates": bool(active),
                "observation": observation,
                "paths": list(dict.fromkeys(path for item in criteria for path in item["paths"])),
                "detail": {
                    "criteria_summary": summary,
                    "configured_skip": bool(not active and skipped),
                    **({"supplementary_criteria": [item["id"] for item in supplementary]} if supplementary else {}),
                },
                "criteria": criteria,
                "criteria_summary": summary,
            })
            continue
        if check.get("todo_reason"):
            results.append({**entry, "status": "todo", "participates": False,
                            "observation": check["todo_reason"], "paths": [], "detail": {}})
            continue
        if check["id"] in waived:
            waiver = waived[check["id"]]
            results.append({**entry, "status": "waived", "participates": True,
                            "observation": f"已豁免：{waiver['reason']}", "paths": [],
                            "detail": {"expires_on": waiver.get("expires_on")}})
            continue
        group = check.get("opt_in")
        if group and group not in ctx.opt_in:
            results.append({**entry, "status": "skipped", "participates": True,
                            "paths": [], "detail": {"opt_in": group},
                            "observation": check.get("opt_in_hint") or f"默认不评估；加 --{group} 启用。"})
            continue
        detected = _detect(ctx, check["id"], group)
        if detected["status"] == "skipped" and not catalog_has_maintenance(ctx.catalog):
            results.append({
                **entry,
                **detected,
                "status": "todo",
                "participates": False,
                "observation": f"本次未执行完整证据：{detected['observation']}",
            })
        else:
            results.append({**entry, "participates": True, **detected})
        _SNAPSHOT_RESULTS[id(ctx)] = results
    return results


def _evaluate_criterion(ctx: RepoContext, check: dict[str, Any],
                        criterion: dict[str, Any]) -> dict[str, Any]:
    base = {
        "id": criterion["id"],
        "text": criterion["text"],
        "level": check.get("level"),
        "assessment_scope": criterion.get("assessment_scope", check.get("assessment_scope", "repository")),
        "configuration_source": criterion.get("configuration_source", "central"),
    }
    if criterion.get("skip"):
        return {
            **base,
            "status": "skipped",
            "participates": False,
            "observation": "检查细则被配置为跳过，不参与父项聚合和评分。",
            "paths": [],
            "detail": {"configured_skip": True},
        }
    if criterion.get("todo_reason"):
        detector_id = criterion.get("detector")
        if not detector_id:
            return {
                **base,
                "status": "todo",
                "participates": False,
                "observation": "该细则没有 detector，暂不检测。",
                "paths": [],
                "detail": {},
            }
        deferred = _detect(ctx, detector_id, None)
        return {
            **base,
            "status": "todo",
            "participates": False,
            "observation": criterion["todo_reason"].replace("TODO", "暂不检测"),
            "paths": [],
            "detail": {"detector": detector_id, "detector_status": deferred["status"]},
        }
    detector_id = criterion.get("detector")
    if not detector_id:
        return {
            **base,
            "status": "failed",
            "observation": "该非 TODO 细则缺少 detector。",
            "paths": [],
            "detail": {},
        }
    previous_sources = ctx._evidence_sources
    ctx._evidence_sources = criterion.get("evidence_sources")
    try:
        outcome = (
            _repository_evidence(ctx, criterion["evidence"])
            if detector_id == "repository-evidence"
            else _detect(ctx, detector_id, None)
        )
        policy = check.get("guidance_evidence", {})
        patterns = policy.get("criteria_patterns", {}).get(criterion["id"])
        scoped_control = bool(patterns and criterion.get("accept_declaration"))
        run_pattern = criterion.get("check_run_pattern")
        conflicting_run = False
        if run_pattern and ctx._evidence_sources is None:
            matches = [run for run in ctx.check_runs if re.search(run_pattern, run["name"], re.I)]
            if criterion.get("measure_duration"):
                # 保留静态配置，同时展示单项用时。多条记录取最长值，不冒充流水线总耗时。
                timed = [run for run in matches if run["duration_seconds"] is not None]
                if timed:
                    run = max(timed, key=lambda r: r["duration_seconds"])
                    prefix = outcome["observation"] if outcome["status"] == "passed" else ""
                    if not prefix:
                        outcome["paths"] = []
                    outcome["status"] = "passed"
                    outcome["observation"] = (prefix + f"当前提交有 {len(timed)} 条检查计时，"
                                              f"最长单项 {run['duration_seconds']:g} 秒，未判定整体效率。")
                    outcome["detail"].update(evidence_kind="imported_check_run", conclusion=run["conclusion"],
                                             duration_seconds=run["duration_seconds"], timed_runs=len(timed),
                                             efficiency_evaluated=False, execution="not_run")
            elif outcome["status"] == "failed" or scoped_control:
                conflicting_run = scoped_control and any(r["conclusion"] in ("failed", "failure") for r in matches)
                success = next((r for r in matches if r["conclusion"] in ("success", "succeeded")), None)
                if success and not conflicting_run:
                    outcome = {
                        "status": "passed", "paths": [],
                        "observation": "当前提交有匹配的成功平台检查，未判断全仓覆盖率。",
                        "detail": {"evidence_kind": "imported_check_run", "conclusion": success["conclusion"],
                                   "duration_seconds": success["duration_seconds"], "execution": "not_run"},
                    }
        # 显式来源优先。只有清单允许的仓库静态项才能复用等价指导。
        if (patterns and (detector_id == "repository-evidence" or scoped_control)
                and ctx._evidence_sources is None and not conflicting_run
                and outcome["status"] == "failed"):
            documents = _document_policy_candidates(ctx, policy)
            matches = _document_policy_matches(ctx, policy, documents, patterns)
            external = not matches and bool(criterion.get("platform_patterns"))
            if external:
                matches = _document_policy_matches(ctx, policy, documents, criterion["platform_patterns"],
                                                   same_clause=True)
            if matches:
                outcome = {
                    "status": "passed", "paths": matches,
                    "observation": ("仓库声明该能力或记录由外部平台管理。未核实接入、覆盖范围或执行结果。"
                                    if external else "发现等价的书面操作规范，仅核对说明，不证明自动化或实际执行。"),
                    "detail": {"evidence_kind": "platform_declaration" if external else "documented_guidance",
                               "execution": "not_run"},
                }
        signals = criterion.get("evidence", {}).get("go_signals")
        if signals and ctx._evidence_sources is None and outcome["status"] == "failed":
            outcome = _go_source_signals(ctx, signals) or outcome
        if ctx._evidence_sources is None and outcome["status"] == "failed":
            configs = criterion.get("evidence", {}).get("update_configs")
            if configs:
                tools = "、".join(configs)
                outcome["observation"] = f"未从 {tools} 配置或 CI 确认自动更新。请核对依赖治理平台的安全修复提单记录。"
                outcome["detail"]["update_config_paths"] = [name for names in configs.values() for name in names]
            if run_pattern:
                outcome["detail"]["platform_check"] = "no_matching_success" if ctx.check_runs else "no_records"
                outcome["observation"] += (" 当前提交的导入记录未匹配成功专项任务。" if ctx.check_runs
                                           else " 本次无可用平台检查记录，外部能力待核验。")
        if scoped_control and ctx._evidence_sources is None:
            detail = outcome["detail"]
            if outcome["status"] == "passed":
                detail["evidence_level"] = {
                    "documented_guidance": "declared",
                    "platform_declaration": "declared",
                    "imported_check_run": "verified",
                }.get(detail.get("evidence_kind"), "configured")
            else:
                detail["evidence_level"] = "unknown" if run_pattern or detail.get("matched_signals") else "missing"
            if conflicting_run:
                detail["platform_check"] = "failure_reported"
                outcome["observation"] += " 存在失败的专项任务，需核对执行结果。"
        if ctx._evidence_sources is not None:
            outcome["detail"]["configured_evidence_sources"] = copy.deepcopy(ctx._evidence_sources)
    finally:
        ctx._evidence_sources = previous_sources
    status = outcome["status"]
    if criterion.get("conditional") and status == "unknown":
        outcome["detail"]["pending_verification"] = True
    observation = outcome["observation"]
    if status in {"unknown", "not_applicable"} and not outcome["detail"].get("pending_verification") and not criterion.get("conditional"):
        status = "todo"
        observation = f"暂不检测：{observation}"
    return {
        **base,
        "status": status,
        "participates": status not in {"todo", "not_applicable"} and base["assessment_scope"] == "repository",
        "observation": observation,
        "paths": outcome["paths"],
        "detail": {"detector": detector_id, **outcome["detail"]},
    }


def catalog_has_maintenance(catalog: dict[str, Any]) -> bool:
    return bool(catalog.get("implementation_checks"))


def _detect(ctx: RepoContext, check_id: str, group: str | None) -> dict[str, Any]:
    function = DETECTORS.get(check_id)
    if function is None:
        return {"status": "unknown", "observation": "Kit 尚未实现该检查的 detector。", "paths": [], "detail": {}}
    try:
        outcome = function(ctx)
    except Exception as error:  # noqa: BLE001 - 单条检查失败不应中断整体扫描
        outcome = CheckResult("unknown", f"检查执行异常：{error}")
    detail = {**outcome.detail, "opt_in": group} if group else outcome.detail
    return {"status": outcome.status, "observation": outcome.observation, "paths": outcome.paths, "detail": detail}


def _go_source_signals(ctx: RepoContext, policy: dict[str, Any]) -> dict[str, Any] | None:
    """同一项目源码文件内组合识别。部分线索只解释缺口，不改变计分分母。"""
    terms = [term.lower() for term in policy["path_terms"]]
    patterns = {k: re.compile(v, re.I) for k, v in policy["patterns"].items()}
    partial = None
    for name in commands_detect.repo_files(ctx.repo, limit=None):
        if (not name.endswith(".go") or name.endswith(("_test.go", ".pb.go", ".gen.go"))
                or not commands_detect._own(name) or not any(term in name.lower() for term in terms)):
            continue
        path = commands_detect.local_file(ctx.repo, name)
        if not path:
            continue
        source = read_text(path)
        if re.search(r"(?m)^// Code generated .* DO NOT EDIT\.", source):
            continue
        # 排除注释、字符串和字段标签，避免把示例文本当成调用。
        code = re.sub(r'(?s)//[^\n]*|/\*.*?\*/|`[^`]*`|"(?:\\.|[^"\\])*"', ' ', source)
        hits = [k for k, pattern in patterns.items() if pattern.search(code)]
        complete = len(hits) == len(patterns)
        if not complete and policy.get("hint") not in hits:
            continue
        result = {"status": "passed" if complete else "failed", "paths": [name],
                  "observation": policy["observation" if complete else "partial"],
                  "detail": {"execution": "not_run", "evidence_kind": "go_source_signals",
                             "matched_signals": hits, "missing_signals": [k for k in patterns if k not in hits]}}
        if complete:
            return result
        if partial is None or len(hits) > len(partial["detail"]["matched_signals"]):
            partial = result
    return partial


def _go_quality_source(ctx: RepoContext, evidence: dict[str, Any], files: list[str]) -> tuple[str, str] | None:
    """只核对项目包边界和显式启用的检查，不执行目标仓库命令。"""
    if evidence.get("go_internal"):
        for name in files:
            if (name.endswith(".go") and not name.endswith("_test.go")
                    and "internal" in Path(name).parts[:-1] and commands_detect._own(name)
                    and commands_detect.local_file(ctx.repo, name)
                    and re.search(r"(?m)^package\s+\w+", read_text(ctx.repo / name))):
                return name, "Go internal 包边界"
    linter = evidence.get("golangci_linter")
    if not linter:
        return None
    for name in (".golangci.yml", ".golangci.yaml"):
        path = commands_detect.local_file(ctx.repo, name)
        if not path:
            continue
        try:
            config = _load_yaml_mapping(path, name).get("linters")
        except CatalogError:
            continue
        if (isinstance(config, dict) and isinstance(config.get("enable"), list)
                and linter in config["enable"] and isinstance(config.get("disable", []), list)
                and linter not in config.get("disable", [])):
            return name, f"golangci-lint 配置启用 {linter}"
    commands = _local_quality_commands(ctx)
    _, documents, _ = _ci_documents(ctx)
    commands.extend((name, cmd) for name, doc in documents.items()
                    for value in _ci_execution_strings(doc) for cmd in _shell_segments(value))
    for name, cmd in commands:
        if not re.match(r"^(?:\S*/)?golangci-lint run ", cmd) or re.search(r" --(?:help|version)\b", cmd):
            continue
        flags = re.findall(r" (?:--(enable-only|enable|disable)|(-[ED]))[= ](\S+)", cmd)
        enabled = {item for flag, short, values in flags if flag != "disable" and short != "-D"
                   for item in values.split(",")}
        disabled = {item for flag, short, values in flags if flag == "disable" or short == "-D"
                    for item in values.split(",")}
        if linter in enabled - disabled:
            return name, f"golangci-lint 命令启用 {linter}"
    return None


def _golangci_active(ctx: RepoContext, cmd: str, section: str, tools: set[str]) -> list[str] | None:
    """核对一次 golangci-lint run 是否启用指定工具，返回所依据的配置文件；未启用返回 None。"""
    if (not re.match(r"^(?:\S*/)?golangci-lint run(?:\s|$)", cmd)
            or re.search(r" (?:--help|-h|--version)(?:\s|$)", cmd)):
        return None
    flags: dict[str, set[str]] = {"enable-only": set(), "enable": set(), "disable": set()}
    for flag, short, values in re.findall(r" (?:--(enable-only|enable|disable)|-([ED]))[= ](\S+)", cmd):
        flags[flag or {"E": "enable", "D": "disable"}[short]].update(values.split(","))
    # --enable-only 会覆盖配置中的 linters，并清空 formatters。
    if flags["enable-only"]:
        return [] if section == "linters" and tools & flags["enable-only"] else None
    # 快速模式会跳过需要类型信息的检查，格式化不受影响。
    if section == "linters" and re.search(r" --fast(?:-only)?(?:=true)?(?:\s|$)", cmd):
        return None
    names, config = [], {}
    if not re.search(r" --no-config(?:=true)?(?:\s|$)", cmd):
        custom = re.search(r" (?:--config|-c)[= ](\S+)", cmd)
        candidates = [custom[1].removeprefix("./")] if custom else [".golangci.yml", ".golangci.yaml"]
        names = [name for name in candidates if commands_detect.local_file(ctx.repo, name)][:1]
        if names:
            try:
                config = _load_yaml_mapping(ctx.repo / names[0], names[0])
            except CatalogError:
                return None
    settings = config.get(section)
    settings = settings if isinstance(settings, dict) else {}
    enable, disable = (value if isinstance(value, list) else []
                       for value in (settings.get("enable"), settings.get("disable")))
    if section == "formatters":
        # formatters 是 v2 才有的段落；v1 不读取它，v2 拒绝加载没有 version: "2" 的配置。
        return names if str(config.get("version")) == "2" and tools & {str(item) for item in enable} else None
    if settings.get("fast") is True or tools & (flags["disable"] | {str(item) for item in disable}):
        return None
    if tools & flags["enable"]:
        return names
    default = re.search(r" --default[= ](\S+)", cmd)
    enabled_by_default = (default[1] if default else settings.get("default")) == "all"
    return names if names and (enabled_by_default or tools & {str(item) for item in enable}) else None


def _golangci_checks_naming(ctx: RepoContext, configs: list[str]) -> bool:
    """revive 已启用时，核对命名规则 var-naming 是否仍然生效。"""
    if not configs:
        return True  # 没有配置文件时使用 revive 默认规则，其中包含 var-naming。
    config = _load_yaml_mapping(ctx.repo / configs[0], configs[0])
    linters = config.get("linters")
    if str(config.get("version")) != "2" or not isinstance(linters, dict):
        return False

    def child(value: Any, key: str, kind: type) -> Any:
        found = value.get(key) if isinstance(value, dict) else None
        return found if isinstance(found, kind) else kind()

    # 排除规则只写 revive 和 var-naming，不限定路径或源码时，会屏蔽全部命名问题。
    for item in child(child(linters, "exclusions", dict), "rules", list):
        if (isinstance(item, dict) and "var-naming" in str(item.get("text", ""))
                and "revive" in (item.get("linters") or ["revive"])
                and not any(item.get(key) for key in ("path", "path-except", "source"))):
            return False
    revive = child(child(linters, "settings", dict), "revive", dict)
    if not revive:
        return True
    # var-naming 报告的置信度最高为 0.9，阈值更高时不会输出任何命名问题。
    confidence = revive.get("confidence")
    if isinstance(confidence, (int, float)) and confidence > 0.9:
        return False
    rules = {item.get("name"): item for item in child(revive, "rules", list) if isinstance(item, dict)}
    naming = rules.get("var-naming")
    if naming is not None:
        excluded = {str(pattern) for pattern in child(naming, "exclude", list)}
        return naming.get("disabled") is not True and not excluded & {"**", "**/*", "**/*.go", "./..."}
    # 一旦写了 revive 设置，默认规则就不再自动启用，须显式打开。
    return revive.get("enable-default-rules") is True or revive.get("enable-all-rules") is True


def _ci_reachable_commands(ctx: RepoContext, documents: dict[str, Any] | None = None) -> list[tuple[str, str]]:
    """收集 CI 直接执行的命令，以及 CI 所调 Make 目标和前置目标中的命令，不执行 make。"""
    documents = _ci_documents(ctx)[1] if documents is None else documents
    result = [(name, cmd) for name, doc in documents.items() for cmd in _ci_check_commands(doc)]
    recipes = _makefile_targets(ctx)
    if not recipes:
        return result
    makefile = next(name for name in ("Makefile", "makefile", "GNUmakefile") if (ctx.repo / name).is_file())
    text = read_text(ctx.repo / makefile)
    defaults = dict(re.findall(r"(?m)^(\w+)\s*[:?]?=\s*([\w./-]+)[ \t]*$", text))
    dependencies: dict[str, list[str]] = {}
    for target, names in re.findall(r"(?m)^([A-Za-z0-9_.\-]+)[ \t]*:(?!=)([^\n]*)", text):
        dependencies.setdefault(target, []).extend(names.split("#", 1)[0].split())
    pending, seen = sorted(_ci_make_targets([cmd for _, cmd in result])), set()
    while pending:
        target = pending.pop()
        if target in seen or target not in recipes:
            continue
        seen.add(target)
        pending.extend(dependencies.get(target, []))
        result.extend((makefile, re.sub(r"^\$\((\w+)\)", lambda m: defaults.get(m[1], m[0]), cmd))
                      for cmd in _check_segments(recipes[target]))
    return result


def _prometheus_alert_files(ctx: RepoContext, files: list[str]) -> list[str]:
    """按内容找 Prometheus 告警规则文件。只有记录规则、注释或无法解析的模板都不算。"""
    import yaml

    found = []
    for name in files:
        if (not name.endswith((".yaml", ".yml")) or not commands_detect._own(name)
                or set(Path(name).parts[:-1]) & {"test", "tests", "testdata", "fixtures", "examples"}):
            continue
        path = commands_detect.local_file(ctx.repo, name)
        if not path or path.stat().st_size > 1024 * 1024:
            continue
        text = read_text(path)
        if "alert" not in text or "expr" not in text:
            continue
        try:
            documents = list(yaml.safe_load_all(text))
        except (yaml.YAMLError, ValueError):
            continue
        for document in documents:
            if not isinstance(document, dict):
                continue
            # 原生规则文件的 groups 在顶层，PrometheusRule 资源的 groups 在 spec 下。
            body = document.get("spec") if document.get("kind") == "PrometheusRule" else document
            groups = body.get("groups") if isinstance(body, dict) else None
            rules = [rule for group in groups if isinstance(group, dict) and isinstance(group.get("rules"), list)
                     for rule in group["rules"]] if isinstance(groups, list) else []
            if any(isinstance(rule, dict) and rule.get("alert") and rule.get("expr") not in (None, "")
                   for rule in rules):
                found.append(name)
                break
    return found


def _update_configured(tool: str, config: dict[str, Any]) -> bool:
    """仅确认存在更新配置，漏洞范围、平台开关和修复结果另查。"""
    if tool == "dependabot":
        updates = config.get("updates")
        return config.get("version") == 2 and isinstance(updates, list) and any(
            isinstance(item, dict) and isinstance(item.get("package-ecosystem"), str)
            and item["package-ecosystem"].strip()
            and (item.get("directory") or item.get("directories"))
            and isinstance(item.get("schedule"), dict) and item["schedule"].get("interval")
            for item in updates
        )
    if config.get("enabled") is False:
        return False
    alerts = config.get("vulnerabilityAlerts")
    if isinstance(alerts, dict) and alerts.get("enabled") is False:
        return False
    return (isinstance(alerts, dict) and alerts.get("enabled") is True
            or any(isinstance(config.get(key), list) and config[key] for key in ("extends", "enabledManagers")))


def _update_source(ctx: RepoContext, configs: dict[str, list[str]]) -> dict[str, Any] | None:
    for tool, names in configs.items():
        for name in names:
            path = commands_detect.local_file(ctx.repo, name)
            if not path:
                continue
            try:
                data = _load_yaml_mapping(path, tool) if tool == "dependabot" else json.loads(read_text(path))
            except (CatalogError, ValueError):
                continue
            if isinstance(data, dict) and _update_configured(tool, data):
                return {"status": "passed", "paths": [name],
                        "observation": f"发现 {tool} 更新配置，未核验严重漏洞覆盖或自动修复执行。",
                        "detail": {"execution": "not_run", "evidence_kind": "dependency_update_config"}}
    return None


def _git_index_evidence(repo: Path, patterns: list[str]) -> dict[str, Any]:
    detail = {"evidence_patterns": patterns, "evidence_kind": "git_index", "execution": "not_run"}
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--stage", "-z", "--",
             *(f":(glob,icase){pattern}" for pattern in patterns)],
            capture_output=True, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return {"status": "unknown", "paths": [], "detail": detail, "observation": "无法读取 Git 索引，未确认文件归属。"}
    paths = []
    for record in result.stdout.split(b"\0"):
        header, separator, raw_path = record.partition(b"\t")
        if separator and header.startswith((b"100644 ", b"100755 ")) and header.endswith(b" 0"):
            path = raw_path.decode("utf-8", errors="surrogateescape")
            if commands_detect.local_file(repo, path) is not None:
                paths.append(path)
    return {"status": "passed" if paths else "failed", "paths": sorted(paths), "detail": detail,
            "observation": "Git 已跟踪匹配的仓库文件。" if paths else "未找到 Git 已跟踪的匹配文件。"}


def _repository_evidence(ctx: RepoContext, evidence: dict[str, Any]) -> dict[str, Any]:
    """按目录声明查找仓库内静态证据；路径和关键词语义留在 checklist。"""
    if evidence.get("git_index_only"):
        return _git_index_evidence(ctx.repo, evidence["paths"])
    if ctx._evidence_sources is None and evidence.get("update_configs"):
        update = _update_source(ctx, evidence["update_configs"])
        if update:
            return update
    if evidence.get("path_scoped_ci") and ctx._evidence_sources is None:
        scoped = _path_scoped_ci(ctx)
        if scoped:
            return {"status": "passed", "paths": sorted(scoped), "detail": {"trigger_paths": scoped},
                    "observation": "同一流水线配置了路径触发和检查入口，仅核对静态配置。"}
    patterns = evidence["paths"]
    files = commands_detect.repo_files(ctx.repo, limit=None)
    if ctx._evidence_sources is None and (evidence.get("go_internal") or evidence.get("golangci_linter")):
        source = _go_quality_source(ctx, evidence, files)
        if source:
            name, description = source
            return {"status": "passed", "paths": [name], "observation": f"发现{description}，未验证运行记录。",
                    "detail": {"execution": "not_run", "evidence_kind": "go_static"}}
    if ctx._evidence_sources is None and evidence.get("ci_golangci_linter"):
        linter = evidence["ci_golangci_linter"]
        for source, cmd in _ci_reachable_commands(ctx):
            configs = _golangci_active(ctx, cmd, "linters", {linter})
            if configs is not None:
                return {"status": "passed", "paths": list(dict.fromkeys([source, *configs])),
                        "observation": f"CI 调用的 golangci-lint 已启用 {linter}，未验证运行记录。",
                        "detail": {"execution": "not_run", "evidence_kind": "go_static"}}
    if ctx._evidence_sources is None and evidence.get("prometheus_alert_rules"):
        alert_files = _prometheus_alert_files(ctx, files)
        if alert_files:
            return {"status": "passed", "paths": alert_files,
                    "observation": "发现 Prometheus 告警规则，未验证是否已在平台生效。",
                    "detail": {"execution": "not_run", "evidence_kind": "prometheus_alert_rules"}}
    matched = sorted({
        relative for relative in files
        if any(
            fnmatch.fnmatch(relative, pattern)
            or ("/**/" in pattern and fnmatch.fnmatch(relative, pattern.replace("/**/", "/")))
            for pattern in patterns
        )
    })
    errors = {}
    document_evidence = evidence.get("document") or all(
        pattern.lower().endswith(".md") for pattern in patterns
    )
    if document_evidence:
        matched, errors = ctx.document_candidates(patterns, environment=evidence.get("environment", False))
    elif ctx._evidence_sources is None and set(matched) & {"AGENTS.md", "README.md"}:
        # 混合配置仍可使用根入口的文档路由；文档必须独立满足，不能与配置拼接关键词。
        matched = sorted(set(matched) | set(_routed_documents(ctx)))
    if not matched:
        if errors:
            return {"status": "unknown", "observation": "指定文档证据来源读取失败。",
                    "paths": list(errors), "detail": {"source_errors": errors}}
        return {
            "status": "failed",
            "observation": f"未找到声明的仓库证据：{', '.join(patterns)}。",
            "paths": [],
            "detail": {"evidence_patterns": patterns},
        }
    if document_evidence:
        result = _repository_document_evidence(ctx, evidence, matched)
        if result["status"] != "passed":
            required_terms = evidence.get("terms_all", []) + evidence.get("terms_any", [])
            if required_terms:
                result["observation"] += " 所需关键词：" + "、".join(required_terms) + "。"
        result["detail"]["source_errors"] = errors
        if evidence.get("environment") and ctx._evidence_sources is None and ctx._environment_discovery:
            result["detail"]["reference_chains"] = ctx._environment_discovery[2]
        if result["status"] != "passed" and errors:
            result["status"] = "unknown"
            result["observation"] = "未取得有效文档正文，且指定来源读取失败。"
        return result
    documents = [name for name in matched if name.lower().endswith(".md")]
    if documents:
        result = _repository_document_evidence(ctx, evidence, documents)
        if result["status"] == "passed":
            return result
    terms_any = [str(term).lower() for term in evidence.get("terms_any", [])]
    terms_all = [str(term).lower() for term in evidence.get("terms_all", [])]
    ci_detail: dict[str, Any] = {}
    ci_patterns = {".codebase/**/*.yaml", ".github/workflows/*.yml", ".gitlab-ci.yml"}
    ci_files, ci_content = [], ""
    if set(patterns) & ci_patterns:
        ci_files, ci_content, ci_detail = _ci_command_text(ctx, invocations_only=evidence.get("ci_invocations_only", False))
    local_text = "\n".join(
        read_text(ctx.repo / relative) for relative in matched
        if relative not in ci_files and not relative.lower().endswith(".md")
        and commands_detect.local_file(ctx.repo, relative) is not None
    ).lower()
    searchable = ci_content.lower() if evidence.get("ci_invocations_only") else local_text + "\n" + ci_content.lower()
    if terms_any and not any(term in searchable for term in terms_any):
        return {
            "status": "failed",
            "observation": f"证据文件存在，但未命中任一必要关键词：{', '.join(terms_any)}。",
            "paths": matched,
            "detail": {"evidence_patterns": patterns, "terms_any": terms_any},
        }
    missing = [term for term in terms_all if term not in searchable]
    if missing:
        return {
            "status": "failed",
            "observation": f"证据文件存在，但缺少必要关键词：{', '.join(missing)}。",
            "paths": matched,
            "detail": {"evidence_patterns": patterns, "missing_terms": missing},
        }
    detail = {"evidence_patterns": patterns}
    if ci_detail:
        detail["ci_expanded_evidence"] = ci_detail
    return {
        "status": "passed",
        "observation": "找到与检查细则匹配的仓库静态证据。",
        "paths": matched,
        "detail": detail,
    }


def _repository_document_evidence(
    ctx: RepoContext, evidence: dict[str, Any], matched: list[str],
) -> dict[str, Any]:
    """逐篇读取文档，至少一篇有正文且独立满足目录声明的关键词。"""
    terms_any = [term.lower() for term in evidence.get("terms_any", [])]
    terms_all = [term.lower() for term in evidence.get("terms_all", [])]
    valid: list[str] = []
    invalid: dict[str, str] = {}
    for relative in matched:
        if relative not in ctx._source_documents and commands_detect.local_file(ctx.repo, relative) is None:
            invalid[relative] = "不是当前仓库拥有的普通文件"
            continue
        content = ctx.document_text(relative)
        metadata, body = {}, content
        if content.startswith("---"):
            try:
                metadata, body = knowledge._frontmatter(content, relative)
            except knowledge.KnowledgeError as error:
                invalid[relative] = str(error)
                continue
        if metadata.get("sync_status") == "blocked" or metadata.get("delivery_status") == "absent":
            invalid[relative] = "来源不可读取或交付物已确认不存在"
            continue
        if any(key in metadata and metadata[key] != value
               for key, value in evidence.get("metadata_if_present", {}).items()):
            invalid[relative] = "显式元数据与所需文档用途不一致"
            continue
        meaningful = re.sub(r"<!--.*?-->", "", body, flags=re.S)
        meaningful = re.sub(r"(?m)^\s*#{1,6}\s+.*$", "", meaningful)
        meaningful = re.sub(r"(?m)^\s{0,3}\[[^\]]+\]:.*$", "", meaningful)
        meaningful = re.sub(r"!?\[[^\]]*\]\([^)]*\)|https?://\S+", "", meaningful)
        meaningful = re.sub(r"\[[^\]]+\](?:\[[^\]]*\])?", "", meaningful)
        meaningful = re.sub(r"(?im)^\s*(?:[-*]\s*)?\[?(?:TODO|TBD|待补充|待填写|待确认)\]?[.。]?\s*$", "", meaningful)
        if not re.search(r"\w", meaningful):
            invalid[relative] = "没有可读取的正文内容（仅标题、元数据、链接或占位）"
            continue
        # 注释不构成正文证据；代码块中的真实命令仍可作为静态入口线索。
        searchable_content = re.sub(r"<!--.*?-->", "", body, flags=re.S)
        if evidence.get("environment"):
            searchable_content = shared_knowledge.markdown_prose(content)
            searchable_content = re.sub(r"(?m)^\s{0,3}\[[^\]]+\]:.*$", "", searchable_content)
            searchable_content = re.sub(
                r"!?\[[^\]]*\]\([^)]*\)|\[[^\]]+\](?:\[[^\]]*\])?|https?://\S+",
                "", searchable_content,
            )
        if evidence.get("affirmative"):
            # 仅排除明确否定或待补的短句，同一篇文档的其他说明仍可独立命中。
            searchable_content = "\n".join(
                clause for clause in re.split(r"[。！？；，\n]", searchable_content)
                if not re.search(r"尚无|暂无|没有|未提供|未建立|不存在|待补|待讨论|待建设|\b(?:TODO|TBD|not yet|no)\b", clause, re.I)
            )
        searchable = searchable_content.lower()
        # 环境角色是独立语义字段；只接受清单显式声明的等值条件，不把其他元数据加入正文。
        role_term = None
        if evidence.get("environment"):
            role = metadata.get("environment_type")
            expected_role = evidence.get("metadata_if_present", {}).get("environment_type")
            if isinstance(role, str) and role == expected_role:
                role_term = f"environment_type: {role}".lower()
        if terms_any and not any(
            term in searchable or term == role_term for term in terms_any
        ):
            invalid[relative] = "未命中任一必要关键词"
            continue
        if any(term not in searchable for term in terms_all):
            invalid[relative] = "单篇文档缺少必要关键词"
            continue
        valid.append(relative)
    return {
        "status": "passed" if valid else "failed",
        "observation": "发现可读取且有正文的匹配文档。" if valid else "未发现可读取且有正文的匹配文档。",
        "paths": valid or matched,
        "detail": {
            "evidence_patterns": evidence["paths"],
            "documents": valid,
            "invalid_documents": invalid,
            "verification_scope": "仓库文档静态检查",
        },
    }


def recheck(ctx: RepoContext, results: dict[str, dict[str, Any]], check_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
    """定向复核：只重跑 check_ids 的 detector，其余结果原样沿用，返回新的 {检查 ID: 结果}。

    fix 写完派生内容后用它更新结论，代替再遍历一遍整个仓库。口径与 evaluate 一致：已豁免和
    未开启的可选检查保持原状；快照检查（CHK-NAV-004）最后求值，比对的是复核之后的其余结果。
    CHK-RUN-001 从不复核——复核不能再执行一次仓库命令。
    """
    updated = dict(results)
    wanted = {check_id for check_id in check_ids if check_id in updated and check_id != "CHK-RUN-001"}
    ordered = sorted(wanted - {"CHK-NAV-004"}) + (["CHK-NAV-004"] if "CHK-NAV-004" in wanted else [])
    for check_id in ordered:
        current = updated[check_id]
        group = (current.get("detail") or {}).get("opt_in")
        if current["status"] == "waived" or (group and group not in ctx.opt_in):
            continue
        if check_id == "CHK-NAV-004":
            _SNAPSHOT_RESULTS[id(ctx)] = [item for key, item in updated.items() if key != check_id]
        try:
            updated[check_id] = {**current, **_detect(ctx, check_id, group)}
        finally:
            _SNAPSHOT_RESULTS.pop(id(ctx), None)
    return updated


def scoring_criteria(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """统一报告计分与细则进阶输入；不改变原父项或细则快照。"""
    return [{
        **criterion,
        "id": f"{check['id']}-{criterion['id']}",
        "level": check["level"], "stage": check["stage"], "dimension": check["dimension"],
        "required": check.get("required", False),
        "participates": (
            criterion.get("participates", True)
            and (criterion.get("status") in {"passed", "failed"}
                 or (criterion.get("status") == "unknown" and criterion.get("detail", {}).get("pending_verification")))
            and not (check.get("detail") or {}).get("configured_skip")
            and check.get("status") != "skipped"
        ),
    } for check in results for criterion in check.get("criteria", [])]


def _minimum_passed(total: int, threshold: float) -> int:
    """与 grade 的除法判定保持一致，避免浮点乘法向上取整多算一项。"""
    return next((n for n in range(total + 1) if total and n / total >= threshold), 0)


def explain_grading(grading: dict, checks: list[dict], catalog: dict, mode: str, compare: bool) -> dict:
    """解释正式结果。对照组仅替换授级范围，不执行检测或修改清单。"""
    explanation = {"scope": catalog.get("progression_scope", "dimensions"), "levels": []}
    simulated = {}
    if compare:
        alternative = grade(checks, {**catalog, "progression_scope": "level"}, mode)
        simulated = {row["id"]: row for row in alternative["levels"]}
        explanation["simulation"] = {"scope": "level", "achieved_level": alternative["achieved_level"]}
    for level in grading["levels"]:
        if level.get("default") or not level.get("defined", True):
            continue
        buckets = []
        for dim in level["dimensions"]:
            total = dim["total"]
            minimum = _minimum_passed(total, dim["threshold"])
            buckets.append({
                "stage": dim["stage"], "dimension": dim["dimension"], "passed": dim["passed"],
                "total": total, "minimum_passed": minimum, "met": dim["met"],
                "rate_gap": max(0, minimum - dim["passed"]), "required_blocking": dim["required_blocking"],
            })
        row = {
            "id": level["id"], "active_buckets": sum(b["total"] > 0 for b in buckets),
            "all_pass_buckets": sum(0 < b["total"] == b["minimum_passed"] for b in buckets),
            "buckets": buckets, "required_blocking": level["required_blocking"],
            "blocked_by_previous": level["blocked_by_previous"],
        }
        if compare:
            alt = simulated[level["id"]]
            row["simulation"] = {
                "minimum_passed": _minimum_passed(alt["total"], alt["threshold"]),
                "met": alt["met"], "awarded": alt["awarded"], "blocked_by_previous": alt["blocked_by_previous"],
            }
        explanation["levels"].append(row)
    return explanation


def grade(results: list[dict[str, Any]], catalog: dict[str, Any], mode: str) -> dict[str, Any]:
    """按清单声明的计分单位与门槛范围连续进阶，高等级结果独立披露。"""
    criteria_grading = catalog.get("grading_unit") == "criteria"
    if criteria_grading:
        results = scoring_criteria(results)
    if catalog.get("implementation_levels"):
        modes = level_modes(catalog)
        levels: list[dict[str, Any]] = []
        for definition in catalog["implementation_levels"]:
            level_id = definition["id"]
            if MODE_RANK[modes[level_id]] > MODE_RANK[mode]:
                continue
            scoped = [item for item in results if item["level"] == level_id]
            threshold = float(catalog.get("pass_threshold", 0.8))
            dimensions = []
            for dimension in dict.fromkeys(item.get("dimension") for item in scoped):
                items = [item for item in scoped if item.get("dimension") == dimension
                         and item.get("status") not in {"skipped", "not_applicable"}
                         and item.get("participates", True)]
                passed = [item for item in items if item["status"] == "passed"]
                required_blocking = [item["id"] for item in items
                                     if item.get("required") and item["status"] != "passed"]
                rate = len(passed) / len(items) if items else 0.0
                met_dimension = bool(items) and rate >= threshold and not required_blocking
                dimensions.append({
                    "dimension": dimension, "met": met_dimension, "threshold": threshold,
                    "pass_rate": rate, "passed": len(passed), "total": len(items),
                    "required_blocking": required_blocking,
                    "blocking": [item["id"] for item in items if item["status"] != "passed"],
                })
            blocking = [
                item for item in scoped
                if item["severity"] == "error" and item["status"] in BLOCKING | {"waived"}
            ]
            met = bool(dimensions) and all(item["met"] for item in dimensions)
            levels.append({
                "id": level_id, "title": definition["title"], "mode": modes[level_id],
                "met": met,
                "passed": sum(item["status"] in PASSING for item in scoped),
                "total": len(scoped),
                "blocking": [item["id"] for item in blocking],
                "caveats": [item["id"] for item in scoped if item["status"] == "skipped"],
                "waived": [item["id"] for item in scoped if item["status"] == "waived"],
                "threshold": threshold,
                "dimensions": dimensions,
            })
        achieved = None
        for entry in levels:
            if not entry["met"]:
                break
            achieved = entry["id"]
        evaluated = [item for item in results if item["status"] != "waived"]
        return {
            "achieved_level": achieved,
            "evaluated_mode": mode,
            "levels": levels,
            "summary": {
                "total": len(results),
                "passed": sum(item["status"] in PASSING for item in evaluated),
                "failed": sum(item["status"] == "failed" for item in evaluated),
                "unknown": sum(item["status"] == "unknown" for item in evaluated),
                "skipped": sum(item["status"] == "skipped" for item in evaluated),
                "waived": sum(item["status"] == "waived" for item in results),
            },
        }
    threshold = float(catalog["pass_threshold"])
    level_order = [level for level in catalog["levels"] if level in catalog["implemented_levels"]]
    levels = [{"id": "L1", "title": "默认基线", "met": True, "awarded": True, "default": True}]
    achieved = "L1"
    previous_awarded = True
    for level_id in level_order:
        level_results = [item for item in results if item["level"] == level_id]
        configured_skip = {
            item["id"]: bool((item.get("detail") or {}).get("configured_skip"))
            for item in level_results
        }
        required_ids = [
            item["id"] for item in level_results
            if item.get("required") and not configured_skip.get(item["id"], False)
            and item.get("participates", True) and item["status"] not in {"todo", "skipped", "not_applicable"}
        ]
        dimensions = []
        for stage, dimension in dict.fromkeys(
                (item["stage"], item["dimension"]) for item in level_results):
            scoped = [
                item for item in level_results
                if item["stage"] == stage and item["dimension"] == dimension
                and item.get("participates", True)
                and item["status"] not in {"not_applicable", "todo", "skipped"}
            ]
            passed = [item for item in scoped if item["status"] == "passed"]
            required = [item["id"] for item in level_results
                        if item["stage"] == stage and item["dimension"] == dimension
                        and item.get("required") and not configured_skip.get(item["id"], False)
                        and item.get("assessment_scope") != "supplementary"
                        and (not criteria_grading or item.get("participates", True))]
            if not scoped and not required and not criteria_grading:
                continue
            required_blocking = [
                check_id for check_id in required
                if next(item["status"] for item in level_results if item["id"] == check_id) != "passed"
            ]
            rate = len(passed) / len(scoped) if scoped else 0.0
            met = rate >= threshold and not required_blocking
            dimensions.append({
                "stage": stage, "dimension": dimension, "met": met,
                "threshold": threshold, "pass_rate": rate,
                "passed": len(passed), "total": len(scoped),
                "required": required, "required_blocking": required_blocking,
                "blocking": [item["id"] for item in scoped if item["status"] != "passed"],
            })
        stages = []
        for stage in dict.fromkeys(item["stage"] for item in level_results):
            scoped = [item for item in dimensions if item["stage"] == stage]
            stages.append({
                "stage": stage, "met": bool(scoped) and all(item["met"] for item in scoped),
                "dimensions": [
                    {"dimension": item["dimension"], "met": item["met"],
                     "passed": item["passed"], "total": item["total"],
                     "pass_rate": item["pass_rate"], "threshold": item["threshold"]}
                    for item in scoped
                ],
            })
        applicable = [
            item for item in level_results
            if not configured_skip.get(item["id"], False)
            and item.get("participates", True)
            and item["status"] not in {"not_applicable", "todo", "skipped"}
        ]
        passed = [item for item in applicable if item["status"] == "passed"]
        required_blocking = [
            check_id for item in dimensions for check_id in item["required_blocking"]
        ]
        if catalog.get("progression_scope") == "level":
            met = (bool(applicable) and len(passed) / len(applicable) >= threshold
                   and not required_blocking)
        else:
            met = bool(dimensions) and all(item["met"] for item in dimensions)
        awarded = previous_awarded and met
        if awarded:
            achieved = level_id
        previous_awarded = awarded
        if catalog.get("progression_scope") == "level":
            blocking = [item["id"] for item in applicable if item["status"] != "passed"] if not met else []
        else:
            blocking = list(dict.fromkeys(
                check_id for item in dimensions if not item["met"] for check_id in item["blocking"]
            ))
        levels.append({
            "id": level_id, "title": "飞书仓库成熟度", "mode": mode,
            "defined": True, "met": met, "awarded": awarded,
            "blocked_by_previous": met and not awarded,
            "threshold": threshold,
            "pass_rate": len(passed) / len(applicable) if applicable else 0.0,
            "passed": len(passed), "total": len(applicable),
            "required": required_ids, "required_blocking": required_blocking,
            "blocking": blocking, "dimensions": dimensions, "stages": stages,
            "caveats": [
                item["id"] for item in level_results if item["status"] in {"todo", "skipped"}
            ],
            "waived": [item["id"] for item in level_results if item["status"] == "waived"],
        })
    for level_id in catalog["levels"]:
        if level_id == "L1" or level_id in level_order:
            continue
        levels.append({
            "id": level_id,
            "title": "飞书仓库成熟度",
            "mode": mode,
            "defined": False,
            "met": False,
            "awarded": False,
            "blocked_by_previous": False,
            "threshold": threshold,
            "pass_rate": 0.0,
            "passed": 0,
            "total": 0,
            "required": [],
            "required_blocking": [],
            "blocking": [],
            "dimensions": [],
            "stages": [],
            "caveats": [],
            "waived": [],
            "reason": "标准当前未定义该等级的检查项。",
        })
    applicable = [
        item for item in results
        if not (item.get("detail") or {}).get("configured_skip")
        and item.get("participates", True)
        and item["status"] not in {"not_applicable", "todo", "skipped"}
    ]
    passed = [item for item in applicable if item["status"] == "passed"]
    pass_rate = len(passed) / len(applicable) if applicable else 0.0
    return {
        "achieved_level": achieved,
        "baseline_level": "L1",
        "evaluated_mode": mode,
        "levels": levels,
        "summary": {
            "total": len(results),
            "participating": len(applicable),
            "passed": len(passed),
            "pass_rate": pass_rate,
            "pass_threshold": threshold,
            "failed": sum(1 for item in applicable if item["status"] == "failed"),
            "unknown": sum(1 for item in applicable if item["status"] == "unknown"),
            "skipped": sum(1 for item in results if item["status"] == "skipped"),
            "waived": sum(1 for item in results if item["status"] == "waived"),
            "todo": sum(1 for item in results if item["status"] == "todo"),
        },
    }


def evaluate_maturity(results: list[dict[str, Any]], catalog: dict[str, Any]) -> dict[str, Any]:
    """汇总多等级直接检测结果；不再进行 CHK-* 依赖映射。"""
    evaluated = results
    participating = [item for item in evaluated if item["participates"] and item["status"] != "not_applicable"]
    grading = grade(evaluated, catalog, "standard")
    if catalog_has_maintenance(catalog):
        passed = sum(item["status"] in PASSING for item in participating)
        achieved = grading["achieved_level"]
        target = catalog.get("target_level", "L2")
        return {
            "id": catalog.get("checklist_id"),
            "version": catalog.get("version"),
            "target_level": target,
            "source": catalog.get("source"),
            "todo_policy": catalog.get("todo_policy"),
            "status": "passed" if achieved == target else "needs-work",
            "score_status": "passed" if achieved == target else "needs-work",
            "summary": {
                "total": len(evaluated),
                "participating": len(participating),
                "passed": passed,
                "pass_rate": passed / len(participating) if participating else 0.0,
                "pass_threshold": 1.0,
                "failed": sum(item["status"] == "failed" for item in participating),
                "unknown": sum(item["status"] == "unknown" for item in participating),
                "todo": sum(item["status"] == "todo" for item in evaluated),
                "required_blocking": [],
            },
            "stages": [],
            "checks": evaluated,
        }
    scored_levels = {item["id"]: item for item in grading["levels"] if not item.get("default")}
    stages = []
    for level_id, stage in dict.fromkeys((item["level"], item["stage"]) for item in evaluated):
        scoped = [
            item for item in evaluated if item["level"] == level_id and item["stage"] == stage
        ]
        scored = [item for item in scoped if item["participates"] and item["status"] != "not_applicable"]
        stage_todo = sum(item["status"] == "todo" for item in scoped)
        grade_for_stage = next((
            item for item in scored_levels[level_id]["stages"] if item["stage"] == stage
        ), None)
        stage_met = bool(grade_for_stage and grade_for_stage["met"])
        stages.append({
            "level": level_id,
            "stage": stage,
            "status": "passed" if stage_met else "needs-work",
            "met": stage_met,
            "dimensions": grade_for_stage["dimensions"] if grade_for_stage else [],
            "passed": sum(item["status"] == "passed" for item in scored),
            "participating": len(scored),
            "total": len(scoped),
            "todo": stage_todo,
        })
    failed = sum(item["status"] == "failed" for item in participating)
    unknown = sum(item["status"] == "unknown" for item in participating)
    todo = sum(item["status"] == "todo" for item in evaluated)
    criteria = [criterion for item in evaluated for criterion in item.get("criteria", [])]
    participating_criteria = [
        criterion for criterion in criteria if criterion.get("participates", True)
    ]
    target = catalog.get("target_level")
    score_status = "passed" if grading["achieved_level"] == target else "needs-work"
    return {
        "id": catalog.get("checklist_id"),
        "version": catalog.get("version"),
        "target_level": catalog.get("target_level"),
        "source": catalog.get("source"),
        "todo_policy": catalog.get("todo_policy"),
        "status": "needs-work" if score_status == "needs-work" else "partial" if todo else "passed",
        "score_status": score_status,
        "summary": {
            "total": len(evaluated),
            "participating": len(participating),
            "passed": sum(item["status"] in PASSING for item in participating),
            # summary 保留父项检测数量；进阶计分事实在 levels，细则数量在 criteria。
            "pass_rate": (sum(item["status"] in PASSING for item in participating) / len(participating)
                          if participating else 0.0),
            "pass_threshold": grading["summary"]["pass_threshold"],
            "failed": failed,
            "unknown": unknown,
            "todo": todo,
            "supplementary": {
                "checks": sum(item.get("assessment_scope") == "supplementary" for item in evaluated),
                "criteria": sum(item.get("assessment_scope") == "supplementary" for item in criteria),
                **{status: sum(item.get("assessment_scope") == "supplementary" and item["status"] == status for item in criteria)
                   for status in ("passed", "failed", "unknown", "not_applicable")},
            },
            "required_blocking": [
                check_id
                for level in grading["levels"] if not level.get("default")
                for check_id in level["required_blocking"]
            ],
            "criteria": {
                "total": len(criteria),
                "participating": len(participating_criteria),
                "evaluated": len(participating_criteria),
                "passed": sum(item["status"] == "passed" for item in participating_criteria),
                "failed": sum(item["status"] == "failed" for item in participating_criteria),
                "unknown": sum(item["status"] == "unknown" for item in participating_criteria),
                "not_applicable": sum(item["status"] == "not_applicable" for item in criteria),
                "todo": sum(item["status"] == "todo" for item in criteria),
                "skipped": sum(item["status"] == "skipped" for item in criteria),
            },
        },
        "stages": stages,
        "checks": evaluated,
    }


# --- L2 原子细则 ------------------------------------------------------------

def _binary_result(condition: bool, passed: str, failed: str, paths: list[str],
                   **detail: Any) -> CheckResult:
    # 上游无法判定时透传 unknown，避免把“看不懂”压成“不合格”。
    if detail.get("source_status") == "unknown":
        return CheckResult("unknown", failed, list(dict.fromkeys(paths)), detail)
    if condition:
        return ok(passed, list(dict.fromkeys(paths)), **detail)
    return bad(failed, list(dict.fromkeys(paths)), **detail)


def _tracked_markdown(ctx: RepoContext, *prefixes: str) -> list[str]:
    return [
        name for name in ctx.tracked_files()
        if name.lower().endswith((".md", ".markdown"))
        and (not prefixes or name.startswith(prefixes))
    ]


def _document_search_text(ctx: RepoContext, relative: str) -> str:
    """规范关键词只取正文；元数据和注释不能代替已存在的规范。"""
    content = ctx.document_text(relative)
    if content.startswith("---"):
        try:
            _, content = knowledge._frontmatter(content, relative)
        except knowledge.KnowledgeError:
            return ""
    return re.sub(r"<!--.*?-->", "", content, flags=re.S)


def _matching_documents(ctx: RepoContext, candidates: Iterable[str],
                        patterns: Iterable[str]) -> list[str]:
    candidates = list(dict.fromkeys(candidates))
    valid = _repository_document_evidence(ctx, {"paths": candidates, "document": True},
                                          candidates)["detail"]["documents"]
    compiled = [re.compile(pattern, re.I | re.M) for pattern in patterns]
    return [
        name for name in valid
        if all(pattern.search(_document_search_text(ctx, name)) for pattern in compiled)
    ]


def _ci_text(ctx: RepoContext) -> tuple[list[str], str]:
    files = commands_detect.detect_ci_files(ctx.repo)
    return files, "\n".join(read_text(ctx.repo / name) for name in files)


def _ci_documents(ctx: RepoContext) -> tuple[list[str], dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Parse CI YAML without treating a template name as executable evidence."""
    try:
        import yaml
    except ImportError:
        files, _ = _ci_text(ctx)
        return files, {}, [{"path": name, "reason": "PyYAML unavailable"} for name in files]

    files = commands_detect.detect_ci_files(ctx.repo)
    documents: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, str]] = []
    for relative in files:
        try:
            document = yaml.safe_load(read_text(ctx.repo / relative)) or {}
        except Exception as error:  # noqa: BLE001 - keep scanning other CI files
            errors.append({"path": relative, "reason": type(error).__name__})
            continue
        if isinstance(document, dict):
            documents[relative] = document
        else:
            errors.append({"path": relative, "reason": "CI root is not a mapping"})
    return files, documents, errors


def _makefile_targets(ctx: RepoContext) -> dict[str, str]:
    """Return Make target recipe bodies; detector stays static and never runs make."""
    makefile = next((ctx.repo / name for name in ("Makefile", "makefile", "GNUmakefile")
                     if (ctx.repo / name).is_file()), None)
    if makefile is None or commands_detect.local_file(ctx.repo, makefile.name) is None:
        return {}
    bodies: dict[str, str] = {}
    current = None
    for line in read_text(makefile).splitlines():
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*:(?![=])(.*)", line)
        if match:
            current = match.group(1)
            bodies.setdefault(current, "")
        elif current and line[:1].isspace():
            bodies[current] += line + "\n"
        elif line and not line.startswith("#"):
            current = None
    return bodies


def _path_scoped_ci(ctx: RepoContext) -> dict[str, list[str]]:
    """识别变更事件的路径白名单，忽略覆盖率范围、全仓通配和仅打印的命令。"""
    scoped = {}
    for name, doc in _ci_documents(ctx)[1].items():
        # PyYAML 默认会将未加引号的 on 解析为 True。
        trigger = doc.get("trigger") or doc.get("on") or doc.get(True)
        if not isinstance(trigger, dict):
            continue
        paths = []
        for event in ("change", "pull_request", "push"):
            config = trigger.get(event)
            patterns = config.get("paths") if isinstance(config, dict) else None
            if not isinstance(patterns, list) or any(p in ("*", "**", "**/*") for p in patterns):
                continue
            paths.extend(p for p in patterns if isinstance(p, str) and p.strip() and not p.startswith("!"))
        if paths and any(
            commands_detect.shell_operations(cmd) & {"test", "build"}
            or re.match(r"make\s+(?:check|verify|test|lint|build)(?:\b|_)", cmd)
            for value in _ci_execution_strings(doc) for cmd in _shell_segments(value)
        ):
            scoped[name] = paths
    return scoped


def _ci_make_targets(commands: list[str]) -> set[str]:
    targets: set[str] = set()
    for line in commands:
        match = re.match(r"^(?:\w+=\S+\s+)*(?:\S*/)?make\s+([A-Za-z0-9_.\-]+)", line)
        if match:
            targets.add(match.group(1))
    return targets


def _ci_timing(ctx: RepoContext) -> CheckResult:
    """区分超时配置、任务计时和模板默认上限，不推断实际运行速度。"""
    files, docs, errors = _ci_documents(ctx)
    contracts = commands_detect.codebase_template_contracts()
    limits, metrics, defaults = [], [], {}
    for path, doc in docs.items():
        jobs = doc.get("jobs")
        jobs = [job for job in jobs.values() if isinstance(job, dict)] if isinstance(jobs, dict) else []
        if path.startswith(".codebase/pipelines/"):
            template = doc.get("template")
            contract = contracts.get(template, {}) if isinstance(template, str) else {}
            timing = contract.get("timing", {})
            when = timing.get("duration_when")
            if when and all(doc.get(k) == v for k, v in when.items()):
                metrics.append(path)
            if timing and "timeout" not in doc:
                defaults[path] = timing["default_timeout_minutes"]
            configs = jobs + ([doc] if timing else [])
            if any(type(job.get("timeout")) is int and 0 < job["timeout"] <= timing.get("max_timeout_minutes", 360)
                   for job in configs):
                limits.append(path)
        elif path.startswith(".github/workflows/"):
            steps = [step for job in jobs if isinstance(job.get("steps"), list)
                     for step in job["steps"] if isinstance(step, dict)]
            if any(type(item.get("timeout-minutes")) is int and item["timeout-minutes"] > 0
                   for item in jobs + steps):
                limits.append(path)
        elif path.startswith(".gitlab-ci.") or path.startswith(".gitlab/ci/"):
            if any(isinstance(job, dict) and ("script" in job or "extends" in job)
                   and re.fullmatch(r"(?:[1-9]\d*\s*(?:hours?|minutes?|seconds?|h|m|s)\s*)+", str(job.get("timeout")))
                   for job in doc.values()):
                limits.append(path)
        for value in _ci_execution_strings(doc):
            for command in _shell_segments(value):
                if re.match(r"^(?:/usr/bin/)?time\s+\S", command):
                    metrics.append(path)
                if re.match(r"^(?:/usr/bin/)?timeout\s+[1-9]\d*[smhd]?\s+\S", command):
                    limits.append(path)
    limits, metrics = sorted(set(limits)), sorted(set(metrics))
    detail = dict(timeout_paths=limits, duration_paths=metrics, default_timeout_minutes=defaults,
                  parse_errors=errors, execution="not_run", efficiency_evaluated=False)
    if not limits and not metrics:
        note = "仅发现模板默认时限。" if defaults else ""
        return bad(note + "未识别到显式超时或耗时统计。可按需核对当前提交的平台检查。", files, **detail)
    summary = []
    if metrics:
        summary.append(f"{len(metrics)} 份 CI 配置启用了耗时统计")
    if limits:
        summary.append(f"{len(limits)} 份 CI 配置显式限制了执行时间")
    return ok("，".join(summary) + "。未判定实际耗时是否达标。", sorted(set(limits + metrics)),
              evidence_kind="ci_timing_configuration", **detail)


def _ci_config_terms(value: Any) -> Iterable[str]:
    """保留 timeout、缓存等配置线索，命令内容只从解析后的执行段获取。"""
    if isinstance(value, dict):
        for key, child in value.items():
            if key not in {"commands", "command", "run", "script", "before_script", "after_script"}:
                yield str(key)
                yield from _ci_config_terms(child)
    elif isinstance(value, list):
        for child in value:
            yield from _ci_config_terms(child)
    elif isinstance(value, str):
        yield value


def _ci_actions(value: Any) -> Iterable[str]:
    """只取明确引用的动作和流水线模板，忽略展示名称。"""
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"uses", "template"} and isinstance(child, str):
                yield child
            elif key not in {"env", "variables", "with"}:
                yield from _ci_actions(child)
    elif isinstance(value, list):
        for child in value:
            yield from _ci_actions(child)


def _ci_command_text(ctx: RepoContext, *, invocations_only: bool = False) -> tuple[list[str], str, dict[str, Any]]:
    """Combine executed CI commands with Makefile recipes referenced by those commands."""
    files, documents, errors = _ci_documents(ctx)
    command_lines = _ci_command_segments(ctx)
    has_codebase_v2_coverage = False
    for relative, document in documents.items():
        lines = _pipeline_strings(document)
        if str(document.get("test_execution_version", "")).lower() == "v2" and isinstance(
            document.get("coverage_config"), dict
        ):
            has_codebase_v2_coverage = any(
                "coverprofile" in line or "codecov_subproject_name" in line
                for line in [*lines, str(document.get("codecov_subproject_name", ""))]
            ) or bool(document.get("codecov_subproject_name"))
    targets = _ci_make_targets(command_lines)
    recipes = _makefile_targets(ctx)
    expanded = [cmd for target in sorted(targets) for cmd in _shell_segments(recipes.get(target, ""))]
    shell_scripts: list[str] = []
    shell_command_lines = [*command_lines, *expanded]
    for line in shell_command_lines:
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if not tokens:
            continue
        if Path(tokens[0]).name in {"bash", "sh"}:
            args = tokens[1:]
            while args and args[0] in {"-e", "-x", "-eu", "-eux", "--"}:
                args = args[1:]
        elif tokens[0].startswith("./"):
            args = tokens
        else:
            continue
        if not args:
            continue
        candidate = args[0].removeprefix("./")
        if not candidate.endswith(".sh") or candidate in shell_scripts:
            continue
        script = commands_detect.local_file(ctx.repo, candidate)
        if script:
            shell_scripts.append(candidate)
            expanded.extend(_shell_segments(read_text(script)))
    config_reader = _ci_actions if invocations_only else _ci_config_terms
    config_terms = [term for doc in documents.values() for term in config_reader(doc)]
    return files, "\n".join([*config_terms, *command_lines, *expanded]), {
        "parsed_files": sorted(documents),
        "parse_errors": errors,
        "make_targets": sorted(targets),
        "shell_scripts": sorted(set(shell_scripts)),
        "codebase_v2_coverage": has_codebase_v2_coverage,
    }


def _json_evidence(ctx: RepoContext, relative: str) -> tuple[dict[str, Any] | None, str | None]:
    path = ctx.repo / relative
    if not path.is_file():
        return None, "evidence file is missing"
    try:
        value = json.loads(read_text(path))
    except (TypeError, ValueError):
        return None, "evidence file is not valid JSON"
    if not isinstance(value, dict):
        return None, "evidence root is not an object"
    return value, None


def _head_revision(repo: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _readme_executable(ctx: RepoContext) -> CheckResult:
    outcome = _l2_readme_development_path(ctx)
    if outcome.status == "passed":
        return ok(
            "开发者可从 README 定位至少一个可执行的开发、构建、运行或测试命令。",
            outcome.paths,
            **outcome.detail,
        )
    return bad(
        "README 未提供可定位的开发、构建、运行或测试命令。",
        outcome.paths,
        **outcome.detail,
    )


def _architecture_docs(ctx: RepoContext) -> list[str]:
    """Canonical architecture path, named profiles, and routed architecture documents."""
    tracked = _tracked_markdown(ctx)
    canonical = [name for name in tracked if name.startswith(("docs/architecture/", "docs/design/architecture/"))]
    named = [
        name for name in tracked
        if name in {"README.md", "AGENTS.md", "docs/agents/repo-profile.md"}
        or re.search(r"(?:^|/)(?:architecture|repo-profile|system-context)(?:-[a-z0-9-]+)?\.md$", name, re.I)
    ]
    routed = [
        name for name in _routed_documents(ctx)
        if re.search(r"架构|architecture|Repo Purpose|仓库职责", _document_search_text(ctx, name), re.I)
    ]
    return list(dict.fromkeys([*canonical, *named, *routed]))


def _architecture_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    docs = _architecture_docs(ctx)
    if criterion == "C1":
        matches = _matching_documents(ctx, docs, (r"架构|architecture|Repo Purpose|仓库职责", r"模块|组件|component|service|目录"))
        label = "仓库架构说明"
    elif criterion == "C2":
        matches = [
            name for name in docs
            if len(set(re.findall(r"(?m)(?:^|[`(])([A-Za-z0-9_.-]+/)", _document_search_text(ctx, name)))) >= 3
            or bool(re.search(r"(?is)```(?:text|tree)?\s*\n(?:[^\n]*/[^\n]*\n){3,}```",
                              _document_search_text(ctx, name)))
        ]
        label = "目录树或至少三个仓库目录入口"
    else:
        matches = _matching_documents(
            ctx, docs, (r"模块|module|组件|component|Main Directories|目录", r"职责|负责|responsibilit|边界|Boundary"),
        )
        label = "模块职责与边界说明"
    return _binary_result(
        bool(matches),
        f"architecture 文档包含{label}。",
        f"architecture 文档缺少可静态确认的{label}。",
        docs,
        matching_documents=matches,
    )


def _decision_document(ctx: RepoContext, path: Path) -> str:
    """同一轮扫描共享文档读取结果，新上下文重新读取。"""
    path = path.resolve()
    if path not in ctx._decision_documents:
        ctx._decision_documents[path] = read_text(path)
    return ctx._decision_documents[path]


def _linked_design_records(ctx: RepoContext, source: Path) -> list[str]:
    """读取真实引用文件的类型标识，不按链接标题或文件名推断。"""
    content = _decision_document(ctx, source)
    records = []
    candidates = []
    design_types = {"technical-design", "change-plan", "design", "decision", "adr"}
    other_types = {"requirement", "prd", "evidence", "index"}
    for target in shared_knowledge.markdown_links(content):
        try:
            parsed = urlsplit(target)
        except ValueError:
            continue
        if parsed.scheme or parsed.netloc or not parsed.path:
            continue
        path = unquote(parsed.path)
        if path.startswith(("/", "\\")) or "\\" in path or not path.lower().endswith(".md"):
            continue
        candidate = source.parent / path
        if not _workitem_repository_file(ctx, candidate):
            continue
        candidates.append(candidate)
    # 名称仅用于优先级；未命名为方案的文件也必须验证，不能凭名称判有无。
    candidates.sort(key=lambda path: not bool(re.search(
        r"技术|方案|设计|决策|design|decision|architecture|adr", path.stem, re.I,
    )))
    for candidate in candidates:
        document = _decision_document(ctx, candidate)
        meta = {}
        if document.startswith("---"):
            try:
                meta, _ = knowledge._frontmatter(document, str(candidate))
            except knowledge.KnowledgeError:
                continue
        tags = meta.get("tags", [])
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            continue
        declared = [meta[key] for key in ("type", "kind") if key in meta]
        if not all(isinstance(value, str) for value in declared):
            continue
        semantics = {value.strip().casefold() for value in [*tags, *declared]}
        if semantics & other_types:
            continue
        if not semantics & design_types:
            continue
        records.append(str(candidate.resolve().relative_to(ctx.repo.resolve())))
    return list(dict.fromkeys(records))


def _design_records(ctx: RepoContext) -> tuple[list[dict[str, Any]], list[str]]:
    if ctx._decision_records is not None:
        return ctx._decision_records
    indexes, requirements = _workitem_document_paths(ctx, include_archive=True)
    items: list[dict[str, Any]] = []
    paths: list[str] = []
    for index in indexes:
        records = _linked_design_records(ctx, index)
        relative = str(index.relative_to(ctx.repo))
        items.append({"workitem": index.parent.name, "index": relative, "records": records})
        paths.extend([relative, *records])
    architecture_records = [
        name for name in _tracked_markdown(ctx, "docs/architecture/")
        if _workitem_repository_file(ctx, ctx.repo / name)
    ]
    for requirement in requirements:
        content = _decision_document(ctx, requirement)
        id_match = re.search(r"(?m)^id:\s*[\"']?([^\"'\s]+)", content)
        requirement_id = id_match.group(1) if id_match else requirement.stem
        records = _linked_design_records(ctx, requirement)
        records.extend(
            name for name in architecture_records
            if requirement_id in _decision_document(ctx, ctx.repo / name)
        )
        records = list(dict.fromkeys(records))
        relative = str(requirement.relative_to(ctx.repo))
        items.append({"workitem": requirement_id, "index": relative, "records": records})
        paths.extend([relative, *records])
    ctx._decision_records = items, list(dict.fromkeys(paths))
    return ctx._decision_records


def _workitem_decision_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    items, paths = _design_records(ctx)
    active_count = sum(item["index"].startswith("docs/workitems/active/") for item in items)
    if not items:
        return bad("active 和 archive 中均未发现受管需求对象，无法建立技术方案评审追溯。",
                   ["docs/workitems/active", "docs/workitems/archive"],
                   active_feature_count=0, archived_feature_count=0, workitem_count=0)
    if criterion == "C1":
        matched = [
            item["workitem"] for item in items
            if item["records"]
            and (
                any(name.startswith("docs/architecture/ADR-") for name in item["records"])
                or re.search(
                    r"评审|review",
                    "\n".join(_decision_document(ctx, ctx.repo / name)
                              for name in [item["index"], *item["records"]]),
                    re.I,
                )
            )
        ]
        label = "可追溯的技术方案评审记录"
    else:
        pattern = r"(?im)^#{1,6}\s+.*(?:决策|结论|选型|方案)" if criterion == "C2" else \
            r"(?im)^#{1,6}\s+.*(?:原因|依据|权衡|取舍|考虑|背景)"
        matched = [
            item["workitem"] for item in items
            if item["records"]
            and any(re.search(pattern, _decision_document(ctx, ctx.repo / name))
                    for name in item["records"])
        ]
        label = "决策结论" if criterion == "C2" else "决策逻辑"
    missing = [item["workitem"] for item in items if item["workitem"] not in matched]
    return _binary_result(
        bool(matched),
        f"active 和 archive 的 {len(items)} 个受管需求对象中有 {len(matched)} 个具备{label}。",
        f"active 和 archive 的 {len(items)} 个受管需求对象中没有任何一个具备{label}。",
        paths,
        active_feature_count=active_count,
        archived_feature_count=len(items) - active_count,
        workitem_count=len(items),
        scope="active and archive feat-* workitems or REQ-*.md requirement objects",
        matching_workitems=matched,
        missing_workitems=missing,
    )


def _decision_section_has_body(ctx: RepoContext, name: str, patterns: list[str]) -> bool:
    """匹配章节必须有实际正文，空标题、链接和占位不提供决策证据。"""
    content = shared_knowledge.markdown_prose(_document_search_text(ctx, name))
    for title, body in _markdown_sections(content):
        if not all(re.search(pattern, "## " + title, re.I | re.M) for pattern in patterns):
            continue
        body = re.split(r"(?m)^\s*#{1,6}\s+", body, maxsplit=1)[0]
        body = re.sub(r"!?\[[^\]]*\]\([^)]*\)|https?://\S+", "", body)
        body = re.sub(r"(?im)^\s*(?:[-*]\s*)?(?:TODO|TBD|待补充|待填写|待确认)[。.]?\s*$", "", body)
        if re.search(r"\w", body):
            return True
    return False


def _decision_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    """优先复用原有需求关联证据，也接受独立的真实 ADR。"""
    linked = _workitem_decision_criterion(ctx, criterion)
    if linked.status == "passed":
        return linked
    catalog = ctx.catalog or load_catalog(distribution.ROOT)
    definition = next(check for check in catalog["checks"] if check["id"] == "L2-DESIGN-DECISION-001")
    policy = definition["decision_evidence"]
    candidates = _document_policy_candidates(ctx, policy)
    identity = re.compile(policy["identity_pattern"])
    candidates = [name for name in candidates
                  if identity.search(name) or identity.search(shared_knowledge.markdown_blocks(ctx.document_text(name)))]
    matches = _document_policy_matches(ctx, policy, candidates, policy["criteria_patterns"][criterion])
    if policy.get("meaningful_sections"):
        matches = [name for name in matches
                   if _decision_section_has_body(ctx, name, policy["criteria_patterns"][criterion])]
    if matches:
        return ok("独立 ADR 或决策记录提供本项证据，不要求绑定 workitems/PRD；未推断评审批准。",
                  matches, **{**linked.detail, "matching_records": matches,
                              "scope": "standalone ADR or linked design record",
                              "review_approval": "not_evaluated", "execution": "not_run"})
    return bad("已检查 active/archive 关联材料及独立 ADR，未确认符合本项的决策记录正文；目录、模板和无效链接不算记录。",
               list(dict.fromkeys([*linked.paths, *candidates])),
               **{**linked.detail, "matching_records": [], "execution": "not_run"})


def _knowledge_document_git_maintainers(repo: Path,
                                        documents: Iterable[str]) -> dict[str, dict[str, str]]:
    candidates = set(documents)
    if not candidates:
        return {}
    try:
        result = subprocess.run(
            [
                "git", "-C", str(repo), "-c", "core.quotePath=false", "log",
                "--format=%x1e%an%x1f%ae", "--name-only", "--", "docs",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode != 0:
        return {}

    maintainers: dict[str, dict[str, str]] = {}
    for record in result.stdout.split("\x1e"):
        lines = record.splitlines()
        if not lines or "\x1f" not in lines[0]:
            continue
        name, email = (part.strip() for part in lines[0].split("\x1f", 1))
        if not name and not email:
            continue
        for relative in lines[1:]:
            relative = relative.strip()
            if relative in candidates and relative not in maintainers:
                maintainers[relative] = {"name": name, "email": email}
    return maintainers


def _declared_document_maintainer(repo: Path, relative: str) -> Any | None:
    try:
        metadata, _ = knowledge._frontmatter(read_text(repo / relative), relative)
    except knowledge.KnowledgeError:
        return None
    for field in ("maintainer", "owner"):
        value = metadata.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, list) and any(str(item).strip() for item in value):
            return value
        if isinstance(value, dict) and value:
            return value
    return None


def _git_last_author(repo: Path, relative: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "log", "-1", "--format=%an <%ae>", "--", relative],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    author = result.stdout.strip()
    return author if result.returncode == 0 and author else None


def _owner_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    if criterion == "C1":
        result = _owner(ctx)
        return _binary_result(
            result.status == "passed",
            result.observation,
            "未确认有效 Owner 规则覆盖仓库文件；需结合实际解析与匹配结果核验。",
            result.paths,
            source_status=result.status, source_observation=result.observation,
            **result.detail,
        )
    if criterion == "C2":
        files = commands_detect.repo_files(ctx.repo, limit=None)
        if (commands_detect.detect_hosting_platform(ctx.repo) == "codebase"
                and ownership.has_codebase_owners(ctx.repo)):
            document = ownership.parse_codebase_owners(ctx.repo)
            _, covered_tuple = ownership.codebase_coverage(document, files)
            covered = list(covered_tuple)
        else:
            document = ownership.parse_codeowners(ctx.repo)
            covered = [name for name in files if ownership.effective_owners(document, name)]
        missing = [name for name in files if name not in covered]
        return _binary_result(
            bool(files) and not document.problems and not missing,
            f"{document.path} 的规则覆盖全部 {len(files)} 个受管文件。",
            f"Owner 规则未完整覆盖仓库：{len(missing)} 个文件无 Owner，"
            f"{len(document.problems)} 个规则解析问题。",
            [document.path or "CODEOWNERS"],
            tracked_file_count=len(files),
            uncovered_count=len(missing),
            uncovered_files=missing[:50],
            parse_problems=list(document.problems),
        )
    docs = [
        name for name in _tracked_markdown(ctx, "docs/")
        if "/workitems/" not in f"/{name}" and Path(name).name.lower() != "readme.md"
    ]
    declared = {
        name: value for name in docs
        if (value := _declared_document_maintainer(ctx.repo, name)) is not None
    }
    git_maintainers = _knowledge_document_git_maintainers(
        ctx.repo, (name for name in docs if name not in declared),
    )
    missing = [
        name for name in docs
        if name not in declared and name not in git_maintainers
    ]
    maintainer_sources = {
        name: "frontmatter" if name in declared else "git_author"
        for name in docs if name not in missing
    }
    return _binary_result(
        bool(docs) and not missing,
        f"全部 {len(docs)} 个知识文档均可通过 Front Matter 或 Git 提交作者定位维护人。",
        f"{len(missing)} 个知识文档既未声明 maintainer/owner，也没有可定位的 Git 提交作者。",
        docs,
        knowledge_document_count=len(docs),
        missing_maintainer=missing,
        maintainer_sources=maintainer_sources,
        declared_maintainers=declared,
        git_maintainers=git_maintainers,
    )


def _rule_docs(ctx: RepoContext) -> list[str]:
    """Discover canonical rules and repository-native rule indexes."""
    tracked = _tracked_markdown(ctx)
    canonical = [name for name in tracked if re.match(r"(?:docs/)?rules?/[^/]+\.md$", name, re.I)]
    native = [
        name for name in tracked
        if name in {"AGENTS.md", "docs/agents/coding-rules.md"}
        or name.startswith(".trae/rules/")
        or re.search(r"(?:^|/)(?:coding-rules|project-rules|conventions?|policies?)(?:-[a-z0-9-]+)?\.md$",
                     name, re.I)
    ]
    return list(dict.fromkeys([*canonical, *native]))


_RULE_DOCUMENT_HEADING = re.compile(r"规则|规范|规约|约定|policy|policies|convention|rule", re.I)
_RULE_NORMATIVE_BODY = re.compile(r"(?:不得|不要|禁止|必须|应当|应该|须|准则|MUST|SHOULD|NEVER|DO NOT)", re.I)
_RULE_SECTION_TITLE = re.compile(
    r"(?:规则|规范|规约|约定|\bpolic(?:y|ies)|\bconventions?|\brules?)(?:$|\s*[：:（(]|\s+for\b)", re.I,
)
_RULE_SCOPE = re.compile(
    r"common-library-ai|related_repos\s*:|适用范围|仓库差异|repository-specific"
    # 明示适用对象，或在标题中指明哪些对象必须遵循规则。
    r"|(?<![不未])适用于[ \t]*[`\w]|\b(?:rules apply|(?:policy|rule) applies) to [`\w]"
    r"|^#{1,6}[ \t]+[^#\n]{2,40}(?:必须|应当|须)遵循的(?:规则|规范)[ \t]*$"
    # 文档明确声明的局部约束、排除边界，或仓库内外的职责划分。
    r"|(?:本文件|本文档?|下文)(?:记录|描述|规定)[^。；，\n]{2,60}(?:特有|专属|，(?:不能覆盖|不覆盖|不包括))"
    r"|\b(?:outside|external to) (?:this|the) repo(?:sitory)?[;.,]\s+(?:this|the) (?:file|document|repo(?:sitory)?) "
    r"(?:defines|declares|documents|covers)\b[^.\n]{1,60}\b(?:ownership|responsibilities|scope)\b",
    re.I | re.M,
)


def _has_rule_paths(ctx: RepoContext, name: str) -> bool:
    """规则文件头用 paths 限定适用文件，格式见 https://code.claude.com/docs/en/memory 。"""
    content = ctx.document_text(name)
    if not content.startswith("---"):
        return False
    try:
        paths = knowledge._frontmatter(content, name)[0].get("paths")
    except knowledge.KnowledgeError:
        return False
    # 官方格式接受 YAML 列表或逗号分隔的字符串。
    patterns = paths.split(",") if isinstance(paths, str) else paths
    return (isinstance(patterns, list) and bool(patterns)
            and all(isinstance(item, str) and item.strip() for item in patterns))


def _is_native_rule_document(ctx: RepoContext, name: str, *, for_scope: bool = False) -> bool:
    """A routed document is a rule source when its identity or normative body declares reusable rules."""
    rule_like_path = name in {"AGENTS.md", "docs/agents/coding-rules.md"} or name.startswith(".trae/rules/") or bool(
        re.search(r"(?:^|/)(?:coding-rules|project-rules|conventions?|policies?)(?:-[a-z0-9-]+)?\.md$",
                  name, re.I)
    )
    if rule_like_path:
        return True
    raw_text = ctx.document_text(name)
    body = _document_search_text(ctx, name)
    if for_scope:
        # 自动生成且禁止手改的参考资料不能只因章节标题被推断为仓库规则。
        if re.match(r"\s*<!--[^>]*(?:auto(?:matically)?[ -]?generated|自动生成)"
                    r"[^>]*(?:do not edit|请勿编辑|禁止修改)", raw_text, re.I):
            return False
        body = shared_knowledge.markdown_blocks(body)
        # 同节应有约束或规则条目，只有“字段：值”的列表不足以证明规则身份。
        for title, section in _markdown_sections(body):
            if _RULE_SECTION_TITLE.search(title) and (
                _RULE_NORMATIVE_BODY.search(section)
                or re.search(r"(?m)^[ \t]*(?:[-*+]|\d+\.)[ \t]+(?![\w -]{1,24}[:：])\S", section)
            ):
                return True
    elif any(_RULE_DOCUMENT_HEADING.search(title) for title, _ in _markdown_sections(body)):
        return True
    front_matter_title = ""
    if raw_text.startswith("---"):
        parts = raw_text.split("---", 2)
        if len(parts) >= 3:
            front_matter_title = parts[1]
    return bool(_RULE_DOCUMENT_HEADING.search(front_matter_title) and _RULE_NORMATIVE_BODY.search(body))


def _rules_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    rules, errors = ctx.document_candidates(["rules/*.md", "docs/rules/*.md"])
    if ctx._evidence_sources is None:
        # Conventional native rule directories are owned repository evidence. Agent docs under
        # docs/agents must be reachable through a real root route; comments or samples do not count.
        routed = set(_routed_documents(ctx))
        native_rules = {
            name for name in _rule_docs(ctx)
            if name.startswith(".trae/rules/")
            or re.match(r"(?:docs/)?rules?/[^/]+\.md$", name, re.I)
            or name in routed
        }
        native_rules.update(
            name for name in routed if _is_native_rule_document(ctx, name, for_scope=criterion == "C3")
        )
        rules = sorted(set(rules) | native_rules)
    if ctx._evidence_sources is not None:
        verified = _repository_document_evidence(
            ctx, {"paths": ["rules/*.md", "docs/rules/*.md"], "document": True}, rules,
        )
        rules = verified["detail"]["documents"]
    if not rules and errors:
        return CheckResult("unknown", "指定规则证据来源读取失败。", list(errors), {"source_errors": errors})
    if criterion == "C1":
        return _binary_result(
            bool(rules),
            f"规则来源包含 {len(rules)} 个 Markdown 文件。",
            "未发现 rules/ 或 docs/rules/ 下的 Markdown 规则。",
            rules or ["docs/rules/"],
        )
    if criterion == "C2":
        return _binary_result(
            bool(rules),
            f"规则来源包含 {len(rules)} 个约束规范文件；暂不反向扫描其他位置。",
            "未发现 rules/ 或 docs/rules/ 下的 Markdown 约束规范。",
            rules or ["docs/rules/"],
            scattered_rule_files=[],
            outside_scan="not_run",
        )
    scoped = [
        name for name in rules
        if _has_rule_paths(ctx, name)
        or _RULE_SCOPE.search(shared_knowledge.markdown_blocks(ctx.document_text(name)))
    ]
    return _binary_result(
        bool(rules) and len(scoped) == len(rules),
        "规则文件均声明了通用规则引用、适用范围或仓库归属。",
        "部分规则文件没有声明通用规则引用、适用范围或仓库归属。",
        rules,
        scoped_rule_files=scoped,
        unscoped_rule_files=[name for name in rules if name not in scoped],
    )


def _simple_scan_entry(ctx: RepoContext, line: str) -> tuple[str, list[str]]:
    """只沿显式引用展开一个 Make 目标和一个脚本，不推断条件、变量或分支。"""
    sources = []

    def single_command(body: str) -> str:
        commands = [part.strip() for part in body.splitlines()
                    if part.strip() and not part.strip().startswith("#")
                    and not re.fullmatch(r"set -(?:e|eu|euo pipefail)", part.strip())]
        return commands[0] if len(commands) == 1 else ""

    line = line.strip()
    target = re.fullmatch(r"make\s+([a-zA-Z0-9_][\w.-]*)", line)
    if target:
        recipe = _makefile_targets(ctx).get(target[1], "")
        line = single_command(recipe).removeprefix("@")
        sources.append("make " + target[1])
    script = re.fullmatch(r"(?:(?:bash|sh)\s+(?:\./)?|\./)([\w./-]+\.sh)", line)
    if script:
        path = commands_detect.local_file(ctx.repo, script[1])
        if not path or not commands_detect._own(script[1]):
            return "", []
        sources.append(script[1])
        line = single_command(read_text(path)).removeprefix("exec ")
    return line, sources


def _dast_dynamic_scan_criterion(ctx: RepoContext) -> CheckResult:
    """只识别同一 CI 命令内的扫描器和目标，不拼接其他文件的实现线索。"""
    catalog = ctx.catalog or load_catalog(distribution.ROOT)
    definition = next(check for check in catalog["checks"]
                      if check["id"] == "L4-TEST-EFFECT-001")
    policy = definition["dynamic_detection"]
    files, documents, errors = _ci_documents(ctx)
    candidates, unsupported = [], []
    for relative, document in documents.items():
        for line in _ci_execution_strings(document):
            line, sources = _simple_scan_entry(ctx, line)
            try:
                lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
                lexer.whitespace_split = True
                tokens = list(lexer)
            except ValueError:
                unsupported.append(relative)
                continue
            if not tokens or tokens[0] in {"echo", "printf", "true", "false", ":"}:
                continue
            if any(t in {"--help", "--version", "-h"} for t in tokens):
                continue
            if tokens[0] == "timeout" and len(tokens) > 2 and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", tokens[1]):
                tokens = tokens[2:]
            if tokens and tokens[0] in {"python", "python3"}:
                tokens = tokens[1:]
            if not tokens:
                continue
            scanner = next((item for item in policy["scanners"]
                            if re.fullmatch(item["command"], Path(tokens[0]).name)), None)
            if scanner is None:
                continue
            if any(token in {";", "&&", "||", "|", "&"} for token in tokens) or "\n" in line:
                unsupported.append(relative)
                continue
            targets = [tokens[index + 1] for index, token in enumerate(tokens[:-1])
                       if token in scanner["target_options"]]
            valid_targets = [target for target in targets if
                             re.fullmatch(r"https?://[^\s]+|\$[A-Za-z_][A-Za-z_0-9]*|\$\{[A-Za-z_][A-Za-z_0-9]*\}", target)]
            if valid_targets:
                candidates.append({"ci_file": relative, "scanner": Path(tokens[0]).name,
                                   "target_configured": True, "via": sources})
    detail = {"configured_scans": candidates, "parse_errors": errors,
              "unsupported_files": sorted(set(unsupported)), "execution": "not_run",
              "runtime_findings": "unknown", "blocking_policy": "not_inferred"}
    if candidates:
        return ok("CI 同一命令配置动态扫描器及 HTTP 目标；未执行扫描，也未判断阻断策略。",
                  sorted({item["ci_file"] for item in candidates}), **detail)
    return bad("未从 CI 命令或其简单入口确认动态扫描器与目标。复杂脚本和平台托管扫描需另行核验。",
               files, **detail)


def _api_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    catalog = ctx.catalog or load_catalog(distribution.ROOT)
    definition = next(check for check in catalog["checks"] if check["id"] == "L2-DESIGN-API-001")
    if criterion == "C1":
        # 显式来源沿用通用读取与版本固定；未配置时保持本地发现，不隐式抓取外链。
        rules, errors = (ctx.document_candidates(["rules/*.md", "docs/rules/*.md"])
                         if ctx._evidence_sources is not None else
                         (list(dict.fromkeys([*_rule_docs(ctx), *_routed_documents(ctx)])), {}))
        matches = _document_policy_matches(ctx, {"prose_only": True}, rules, definition["design_patterns"])
        detail = {"matching_documents": matches, "source_errors": errors,
                  "verification_scope": "design_document", "execution": "not_run",
                  "contract_validation": "not_evaluated", "design_enforcement": "not_evaluated"}
        if not matches and errors:
            return CheckResult("unknown", "接口规范指定来源无法完整读取，需核验；不据此判断规范缺失。",
                               list(dict.fromkeys([*rules, *errors])), detail)
        return _binary_result(
            bool(matches), "存在可读取的接口设计规范或等价描述；未验证实际执行。",
            "已检查的可读材料未提供接口设计规范或等价描述。", matches or rules, **detail)
    policy = definition.get("api_detection")
    if policy:
        files = ctx.tracked_files()
        contracts = {}
        trace = api_checks.APITrace(ctx.repo, files, policy)
        for name in files:
            match = trace.contract(name)
            if match:
                contracts.setdefault(match[0], []).append(match[1])

        sources = list(dict.fromkeys([*_rule_docs(ctx), *_routed_documents(ctx),
                                      *[name for name in ("README.md", "AGENTS.md") if name in files]]))
        patterns = [re.compile(pattern, re.I) for pattern in definition.get("external_contract_patterns", [])]
        external = []
        for name in sources:
            content = shared_knowledge.markdown_blocks(_document_search_text(ctx, name))
            content = re.sub(r"~~.*?~~", "", content, flags=re.S)
            if patterns and any(all(pattern.search(line) for pattern in patterns) for line in content.splitlines()):
                external.append(name)
        if not contracts and not external:
            return bad("仓库未发现可关联的真实 API 契约文件。", [], contracts={}, execution="not_run")
        detail = trace.result(commands_detect.detect_ci_files(ctx.repo))
        if external:
            detail.update(external_contract_sources=external, external_contract_validation="not_verified")
        checks = detail["checks"]
        paths = detail["sources"] + external + [path for check in checks for _, path in check["contracts"]]
        if criterion == "C2" and checks:
            return ok("CI 可静态关联接口校验或生成物一致性检查；未执行命令。", paths, **detail)
        if criterion == "C3" and any(check["known_tool"] for check in checks):
            return ok("接口检查已关联可识别工具及真实契约输入；未执行命令。", paths, **detail)
        if external:
            return CheckResult("unknown", "项目已说明外部接口定义位置，但无法静态核实对应 CI 校验；需核验。",
                               paths, detail)
        if detail["unknown"] or (criterion == "C3" and checks):
            return CheckResult("unknown", "接口检查调用链或工具无法完整静态判定；需核验。",
                               paths, detail)
        return bad("CI 未关联真实接口契约的校验机制；仅代码生成不视为校验。", paths, **detail)

    ci_files, ci_content, ci_detail = _ci_command_text(ctx)
    commands = _ci_command_segments(ctx)
    # 契约和校验必须出现在同一执行命令中，job 名称和 echo 不提供证据。
    matched = [
        command for command in commands
        if re.search(r"(?i)openapi|swagger|\.proto\b|proto(?:buf)?|thrift|idl|api\s*hub|\bbuf\b", command)
        and re.search(r"(?i)lint|check|validate|breaking|diff|compat", command)
    ]
    if criterion == "C2":
        valid = bool(matched)
        failed = "CI 配置没有同时出现接口定义和校验机制。"
    else:
        valid = any(
            re.search(r"(?i)\bbuf\b|protoc|swagger-cli|spectral|openapi-generator|api_ci|api-hub|apihub|hertztool",
                      command)
            for command in matched
        )
        failed = "CI 配置没有把接口定义检查绑定到可识别的校验工具。"
    return _binary_result(
        valid,
        "CI 配置包含接口定义校验及对应工具。",
        failed,
        ci_files,
        **ci_detail, execution="not_run", verification_scope="CI_configuration",
        contract_validation="not_executed",
    )


def _bootstrap_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    if criterion == "C1":
        check = next(item for item in (ctx.catalog or load_catalog(distribution.ROOT))["checks"]
                     if item["id"] == "L2-CODE-ENV-002")
        evidence = next(item["evidence"] for item in check["criteria"] if item["id"] == "C1")
        result = _repository_evidence(ctx, evidence)
        return CheckResult(result["status"], result["observation"], result["paths"], result["detail"])
    candidates = [
        item for item in commands_detect.detect_candidates(ctx.repo)
        if item["operation"] == "bootstrap" and item["argv"][0] != "emo" and _documented_commands(ctx, item["argv"])
    ]
    candidates.extend(item for item in _emo_entries(ctx) if item["operation"] == "bootstrap")
    if criterion == "C1":
        valid = bool(candidates)
    else:
        real_make = {
            tuple(item["argv"]) for item in commands_detect.detect_make(ctx.repo, verified_only=True)
            if item["operation"] == "bootstrap"
        }
        valid = any(
            tuple(item["argv"]) in real_make
            or re.search(
                r"(?i)(?:^|\s)(?:"
                r"mise\s+install|devbox\s+(?:install|shell)|make\s+(?:install-dev|setup|init[-_]env)|"
                r"(?:npm|pnpm|yarn|bun)\s+(?:ci|install)|emo\s+(?:i|install)|"
                r"docker\s+compose|podman\s+compose"
                r")(?:\s|$)",
                " ".join(item["argv"]),
            )
            for item in candidates
        )
    paths = list(dict.fromkeys(
        [item["source"].split(":", 1)[0] for item in candidates]
        + [name for item in candidates
           for name in (item.get("documented_in") or _documented_commands(ctx, item["argv"]))]
    ))
    return _binary_result(
        valid,
        "文档中的单一初始化命令可关联到依赖安装或环境初始化机制。",
        "未找到文档化且可完成依赖安装或环境初始化的单一命令。",
        paths or ["README.md", "AGENTS.md"],
        setup_commands=candidates,
    )


def _pnpm_results(ctx: RepoContext) -> dict[str, CheckResult]:
    # 同一轮的三个细则共享一次锁文件解析。混合仓库沿用已有的 Go 模块检查。
    if ctx._pnpm_lock is None:
        if pnpm_evidence.applies(ctx.repo) and not any(Path(p).name == "go.mod" for p in ctx.tracked_files()):
            _, documents, _ = _ci_documents(ctx)
            ci = {name: list(_ci_check_commands(doc)) for name, doc in documents.items()
                  if commands_detect.local_file(ctx.repo, name)}
            ctx._pnpm_lock = {key: CheckResult(**value) for key, value in pnpm_evidence.checks(ctx.repo, ci).items()}
        else:
            ctx._pnpm_lock = {}
    return ctx._pnpm_lock


def _dependency_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    if results := _pnpm_results(ctx):
        return results[criterion]
    result = _l2_locked_dependencies(ctx)
    label = {
        "C1": "直接依赖版本锁",
        "C2": "间接依赖版本锁",
        "C3": "本地与 CI 可复现依赖配置",
    }[criterion]
    return _binary_result(
        result.status == "passed",
        f"{label}证据完整。",
        f"{label}证据不完整：{result.observation}",
        result.paths,
        source_status=result.status,
        **result.detail,
    )


def _ci_execution_strings(value: Any, executable: bool = False, *, checks: bool = False) -> list[str]:
    """只保留 CI 执行字段。检查项额外排除显式允许失败的任务和变量。"""
    if isinstance(value, dict):
        if checks and (value.get("continue-on-error") or value.get("allow_failure") or value.get("if") is False):
            return []
        if executable:
            return _ci_execution_strings(value.get("command"), True, checks=checks)
        return [line for key, child in value.items()
                if not checks or key not in {"env", "envs", "environment", "variables", "inputs", "with", "trigger", "on", True}
                for line in _ci_execution_strings(
                    child, str(key) in {"commands", "run", "script", "before_script", "after_script"}, checks=checks)]
    if isinstance(value, list):
        return [line for child in value for line in _ci_execution_strings(child, executable, checks=checks)]
    return [value] if executable and isinstance(value, str) else []


def _ci_command_segments(ctx: RepoContext) -> list[str]:
    """从 CI 执行字段提取简单命令段，不执行脚本。"""
    _, documents, _ = _ci_documents(ctx)
    return [cmd for document in documents.values() for value in _ci_execution_strings(document)
            for cmd in _shell_segments(value)]


def _shell_segments(value: str) -> list[str]:
    commands = []
    for line in value.splitlines():
        try:
            lexer = shlex.shlex(line.lstrip().lstrip("@"), posix=True, punctuation_chars=";&|")
            lexer.whitespace_split = True
            segments: list[list[str]] = [[]]
            for token in lexer:
                if token in {"&&", "||", ";", "|"}:
                    segments.append([])
                else:
                    segments[-1].append(token)
            for segment in segments:
                if segment and segment[0] not in {"echo", "printf", "true", "false", ":"}:
                    commands.append(" ".join(segment))
        except ValueError:
            continue
    return commands


def _expand_package_script_command(
    command: str, scripts: dict[str, str], seen: frozenset[str] = frozenset(),
) -> list[str]:
    """Expand one simple package-manager script invocation into its declared shell segments."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return [command]
    if not tokens:
        return []
    script_name = None
    if len(tokens) >= 3 and tokens[0] in {"npm", "pnpm"} and tokens[1] in {"run", "run-script"}:
        script_name = tokens[2]
    elif len(tokens) >= 3 and tokens[:2] == ["emo", "run-pnpm"]:
        script_name = tokens[3] if tokens[2] == "run" and len(tokens) > 3 else tokens[2]
    elif len(tokens) >= 3 and tokens[0] == "emo" and tokens[1] == "run":
        script_name = tokens[2]
    elif len(tokens) >= 2 and tokens[0] in {"pnpm", "yarn", "emo"}:
        script_name = tokens[1]
    elif tokens[:2] == ["npm", "test"]:
        script_name = "test"
    if script_name not in scripts or script_name in seen or len(seen) >= 4:
        return [command]
    expanded: list[str] = []
    next_seen = seen | {script_name}
    for segment in _check_segments(scripts[script_name]):
        expanded.extend(_expand_package_script_command(segment, scripts, next_seen))
    return expanded or [command]


def _local_quality_commands(ctx: RepoContext) -> list[tuple[str, str]]:
    """只读取明确的工具调用和简单变量默认值，不执行 Make、Hook 或 npm scripts。"""
    result = []
    makefile = next((name for name in ("Makefile", "makefile", "GNUmakefile")
                     if commands_detect.local_file(ctx.repo, name)), None)
    if makefile:
        defaults = dict(re.findall(r"(?m)^(\w+)\s*[:?]?=\s*([\w./-]+)[ \t]*$",
                                   read_text(ctx.repo / makefile)))
        for target, body in _makefile_targets(ctx).items():
            if target.startswith(".") or commands_detect._unsafe_target(target):
                continue
            for cmd in _shell_segments(body):
                cmd = re.sub(r"^\$\((\w+)\)", lambda m: defaults.get(m[1], m[0]), cmd)
                result.append((makefile, cmd))
    for name in (".githooks/pre-commit", ".husky/pre-commit", ".husky/pre-push"):
        file = commands_detect.local_file(ctx.repo, name)
        if file:
            result.extend((name, cmd) for cmd in _shell_segments(read_text(file)))
    for scope, package in ctx.node_projects().items():
        scripts = commands_detect.node_scripts(package)
        for script_name, body in scripts.items():
            source = f"{(Path(scope) / 'package.json').as_posix()}:scripts.{script_name}"
            for segment in _check_segments(body):
                for cmd in _expand_package_script_command(segment, scripts):
                    result.append((source, cmd))
    return result


def _frontend_naming_config_sources(ctx: RepoContext) -> list[str]:
    """Find an explicit naming rule in declared frontend lint configuration files."""
    patterns = (
        r"(?:^|/)\.eslintrc(?:\.[\w-]+)?$",
        r"(?:^|/)eslint\.config\.[\w-]+$",
        r"(?:^|/)\.oxlintrc(?:\.json)?$",
        r"(?:^|/)oxlint\.config\.[\w-]+$",
    )
    sources = []
    for relative in ctx.tracked_files():
        if not any(re.search(pattern, relative) for pattern in patterns):
            continue
        path = commands_detect.local_file(ctx.repo, relative)
        if path and re.search(r"(?i)naming-convention|naming_convention", read_text(path)):
            sources.append(relative)
    return sources


def _static_check_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    ci_files, ci_content, detail = _ci_command_text(ctx)
    is_go = any(Path(name).name == "go.mod" for name in ctx.tracked_files())
    patterns = {
        "C1": r"(?i)gofmt|goimports|prettier|oxfmt|biome\s+format|black|ruff\s+format|clang-format|format.?check|fmt-diff",
        "C2": (r"(?i)golangci|staticcheck|go\s+vet|revive|lint-diff"
               if is_go else r"(?i)eslint|oxlint|stylelint|biome\s+(?:check|lint)|ruff\s+check|pylint|lint"),
        "C3": r"(?i)revive|golint|checkstyle|naming-convention|naming_convention|naming|命名",
        "C4": r"(?i)go\s+(?:build|test|vet)|mypy|pyright|(?:vue-)?tsc|type.?check",
    }
    labels = {"C1": "格式化", "C2": "Lint", "C3": "命名", "C4": "类型"}
    # Raw YAML is handled by the structural YAML visitor above. For Makefile/shell evidence,
    # read only the expanded recipe/script bodies identified by _ci_command_text. This prevents
    # non-executable YAML keys such as name or environment.command from creating false evidence.
    recipes = _makefile_targets(ctx)
    expanded_bodies = [recipes[target] for target in detail.get("make_targets", []) if target in recipes]
    for script in detail.get("shell_scripts", []):
        path = ctx.repo / script
        if path.is_file():
            expanded_bodies.append(read_text(path))
    expanded_commands = [cmd for body in expanded_bodies for cmd in _shell_segments(body)]
    if criterion == "C4" and not is_go and ctx.node_projects():
        _, workflows, _ = _ci_documents(ctx)
        commands = [cmd for doc in workflows.values() for cmd in _ci_check_commands(doc)]
        commands.extend(expanded_commands)
    else:
        commands = [*_ci_command_segments(ctx), *expanded_commands]
    local_commands = _local_quality_commands(ctx)
    valid = any(re.search(patterns[criterion], command) for command in commands)
    if not valid:
        # 本地入口不能只凭目标名称得分，须存在实际工具调用。
        local_tools = {
            "C1": r"(?:goimports(?:-reviser)?|gofmt|black|prettier|oxfmt|clang-format|ruff format)(?:\s|$)",
            "C2": r"(?:golangci-lint run|go vet|staticcheck|revive|eslint|oxlint|stylelint|pylint|ruff check)(?:\s|$)",
            "C3": r"(?:(?:revive|golint|checkstyle)(?:\s|$)|golangci-lint run\b.*?--enable(?:-only)?[= ](?:[\w-]+,)*revive(?:,|\s|$))",
            "C4": r"(?:go (?:test|build|vet)|mypy|pyright|(?:vue-)?tsc)(?:\s|$)",
        }
        sources = sorted({name for name, cmd in local_commands
                          if re.match(r"^(?:\S*/)?" + local_tools[criterion], cmd)
                          and not re.search(r"(?:--help|--version)(?:\s|$)", cmd)})
        if sources:
            return ok(f"发现{labels[criterion]}工具调用入口，未确认远端执行或覆盖范围。",
                      sources, evidence_kind="repository_command", execution="not_run")
        if criterion == "C1":
            for source, cmd in [*_ci_reachable_commands(ctx), *local_commands]:
                configs = _golangci_active(ctx, cmd, "formatters", {"gofmt", "gofumpt", "goimports"})
                if configs is not None:
                    return ok("golangci-lint 调用入口已启用格式化工具，未确认远端执行或覆盖范围。",
                              list(dict.fromkeys([source, *configs])),
                              evidence_kind="repository_configuration", execution="not_run")
        if criterion == "C3":
            for source, cmd in [*_ci_reachable_commands(ctx), *local_commands]:
                configs = _golangci_active(ctx, cmd, "linters", {"revive"})
                if configs is not None and _golangci_checks_naming(ctx, configs):
                    return ok("golangci-lint 调用入口已启用 revive 命名规则，未确认远端执行或覆盖范围。",
                              list(dict.fromkeys([source, *configs])),
                              evidence_kind="repository_configuration", execution="not_run")
            naming_sources = _frontend_naming_config_sources(ctx)
            has_lint_entry = any(
                re.search(patterns["C2"], command) for command in commands
            ) or any(
                re.match(r"^(?:\S*/)?" + local_tools["C2"], cmd)
                and not re.search(r"(?:--help|--version)(?:\s|$)", cmd)
                for _, cmd in local_commands
            )
            if naming_sources and has_lint_entry:
                return ok("发现前端 Lint 入口显式启用命名规则；未确认远端执行或覆盖范围。",
                          naming_sources, evidence_kind="repository_configuration", execution="not_run")
    return _binary_result(
        valid,
        f"CI 配置包含{labels[criterion]}检查。",
        f"CI 或仓库命令中未发现可识别的{labels[criterion]}检查。",
        ci_files,
        pattern=patterns[criterion],
        **detail,
    )


def _ignore_build_artifacts(ctx: RepoContext, criterion: str) -> CheckResult:
    path = ctx.repo / ".gitignore"
    entries = {
        line.strip()
        for line in read_text(path).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    } if path.is_file() else set()
    required: list[list[str]] = []
    stacks = []
    if any(Path(name).name == "go.mod" for name in ctx.tracked_files()):
        stacks.append("go")
        required.extend([["*.test"], ["*.out"], ["output", "outputs"]])
    if any(Path(name).name == "package.json" for name in ctx.tracked_files()):
        stacks.append("node")
        required.extend([["node_modules"], ["dist", "build"]])
    if any(Path(name).name == "pyproject.toml" for name in ctx.tracked_files()):
        stacks.append("python")
        required.extend([["__pycache__"], [".venv", "venv"], ["dist", "build"]])
    missing = [options for options in required
               if not any(_gitignore_covers(entries, option) for option in options)]
    valid = path.is_file() and bool(stacks) and not missing
    label = "构建产物忽略规则" if criterion == "C2" else "与技术栈匹配的忽略规则"
    return _binary_result(
        valid,
        f".gitignore 包含{label}。",
        f".gitignore 缺少{label}。",
        [".gitignore"],
        stacks=stacks,
        missing_alternatives=missing,
    )


def _codebase_protected_branch_facts(ctx: RepoContext) -> dict[str, Any]:
    """读取 Codebase 默认分支及其保护规则；API 不可用时明确返回 unavailable。"""
    if ctx._hosting_platform is not None:
        return ctx._hosting_platform

    result = subprocess.run(
        ["git", "-C", str(ctx.repo), "remote", "get-url", "origin"],
        capture_output=True, text=True, timeout=5, check=False,
    )
    remote = result.stdout.strip() if result.returncode == 0 else ""
    match = re.search(
        r"(?:git@|https?://)(?:code\.byted\.org|code-tx\.byted\.org)[:/]([^\s]+?)(?:\.git)?$",
        remote,
    )
    if not match:
        ctx._hosting_platform = {"status": "unavailable", "error": "Codebase origin is unavailable"}
        return ctx._hosting_platform
    repository = match.group(1).strip("/")

    def request(*args: str) -> dict[str, Any] | None:
        try:
            response = subprocess.run(
                ["bytedcli", "--json", "codebase", *args],
                capture_output=True, text=True, timeout=20, check=False,
            )
            payload = json.loads(response.stdout)
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
            return None
        if (response.returncode != 0 or not isinstance(payload, dict)
                or payload.get("status") != "success"):
            return None
        data = payload.get("data")
        return data if isinstance(data, dict) else None

    repository_info = request("repo", "get", repository)
    repository_data = (repository_info or {}).get("Repository", {})
    default_branch = repository_data.get("DefaultBranch") if isinstance(repository_data, dict) else None
    if not isinstance(default_branch, str) or not default_branch:
        ctx._hosting_platform = {"status": "unavailable", "error": "Codebase default branch could not be read",
                                 "repository": repository}
        return ctx._hosting_platform

    branch_rules: list[dict[str, Any]] = []
    for page in range(1, 101):
        rules_data = request("repo", "protected-branch", "rule", "list", "-R", repository,
                             "--page", str(page), "--page-size", "100")
        page_rules = (rules_data or {}).get("ProtectedBranches")
        if not isinstance(page_rules, list):
            ctx._hosting_platform = {"status": "unavailable", "error": "Codebase protected-branch rules could not be read",
                                     "repository": repository, "default_branch": default_branch}
            return ctx._hosting_platform
        branch_rules.extend(item for item in page_rules if isinstance(item, dict))
        if len(page_rules) < 100:
            break

    matching = [
        item for item in branch_rules
        if isinstance(item, dict)
        and isinstance(item.get("NamePattern"), str)
        and fnmatch.fnmatchcase(default_branch, item["NamePattern"])
    ]
    configurations: list[dict[str, Any]] = []
    for rule in matching:
        rule_id = rule.get("Id")
        if not rule_id:
            continue
        data = request("repo", "protected-branch", "rule", "get", "-R", repository, "--id", str(rule_id))
        config = (data or {}).get("config") if isinstance(data, dict) else None
        if not isinstance(config, dict):
            ctx._hosting_platform = {"status": "unavailable", "error": "Codebase protected-branch rule details could not be read",
                                     "repository": repository, "default_branch": default_branch}
            return ctx._hosting_platform
        configurations.append(config)

    denied = {"nobody", "no one", "no_one", "none", "no access", "deny", "禁止", "0"}
    protected = bool(configurations)
    facts = {
        "protected_default_branch": protected,
        "direct_push_blocked": protected and all(
            str(config.get("push_access", "")).strip().lower() in denied
            and str(config.get("force_push_access", "")).strip().lower() in denied
            for config in configurations
        ),
        "review_required": protected and all(config.get("require_review") is True for config in configurations),
        "code_owner_review_required": protected and all(
            config.get("require_code_owner_review") is True for config in configurations
        ),
        "required_ci": protected and all(config.get("require_check_run_pass") is True for config in configurations),
        "approval_required": protected and all(
            any(
                isinstance(rule, dict)
                and isinstance(rule.get("approvals_required"), int)
                and rule["approvals_required"] > 0
                for rule in config.get("review_rules", [])
            )
            for config in configurations
        ),
    }
    ctx._hosting_platform = {
        "source": "codebase/bytedcli",
        "status": "available",
        "repository": repository,
        "default_branch": default_branch,
        "facts": facts,
        "matching_rule_count": len(configurations),
    }
    return ctx._hosting_platform


def _merge_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    docs = [name for name in ("AGENTS.md", "README.md", ".agentnative/mr-submission-guide.md")
            if (ctx.repo / name).is_file()]
    content = "\n".join(read_text(ctx.repo / name) for name in docs)
    if criterion == "C2":
        valid = bool(re.search(r"(?i)(?:MR|PR|合入|merge).{0,100}(?:审批|批准|review|CI|测试|门禁)", content))
        return _binary_result(valid, "仓库文档明确合入准入规范。",
                              "仓库文档未明确 MR/PR 合入准入规范。", docs)
    platform = _codebase_protected_branch_facts(ctx)
    if platform.get("status") != "available":
        return CheckResult("unknown", "无法读取 Codebase 实时保护规则；仓库文档不能替代平台设置事实。", [],
                           {"platform": platform, "fact": "protected branch settings unavailable"})
    facts = platform.get("facts", {})
    if criterion == "C1":
        valid = facts.get("protected_default_branch") is True and facts.get("direct_push_blocked") is True
        return _binary_result(valid, "Codebase 默认分支已保护并限制直接及强制推送。",
                              "Codebase 默认分支未保护，或仍允许直接/强制推送。", [], platform=platform)
    fields = ("review_required", "code_owner_review_required", "required_ci", "approval_required")
    valid = all(facts.get(field) is True for field in fields)
    return _binary_result(valid, "Codebase 保护规则要求 Review、CodeOwner、必需 Check Run 和审批。",
                          "Codebase 保护规则未同时要求 Review、CodeOwner、必需 Check Run 和审批。", [],
                          platform=platform, required_facts=list(fields))


def _unit_tests_present(ctx: RepoContext) -> CheckResult:
    tests = [
        name for name in ctx.tracked_files()
        if re.search(r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.go|[^/]+\.(?:test|spec)\.[jt]sx?)$", name)
    ]
    return _binary_result(
        bool(tests),
        f"发现 {len(tests)} 个单元测试文件。",
        "未发现可识别的单元测试文件。",
        tests,
        test_file_count=len(tests),
    )


def _check_segments(value: str) -> Iterable[str]:
    """只看普通命令调用，不将 heredoc、查询参数或显式吞错当作检查入口。"""
    if "<<" in value:
        return
    for line in value.splitlines():
        if "||" in line:
            continue
        for cmd in _shell_segments(line):
            cmd = re.sub(r"^(?:env\s+)?(?:[A-Za-z_]\w*=\S+\s+)*", "", cmd)
            cmd = re.sub(r"^(?:npx(?: --yes)?|(?:emo run-pnpm |pnpm |npm |yarn )exec)\s+", "", cmd)
            if re.match(r"^(?:\S*/)?(?:vue-)?tsc\s", cmd) and re.search(
                    r"\s(?:--init|--listFilesOnly|--noCheck|--clean|-h|-v)(?:\s|=|$)", cmd):
                continue
            if not re.search(r"(?:^|\s)(?:--help|--version|--listTests|--showConfig|--dry-run)(?:\s|=|$)", cmd):
                yield cmd


def _ci_check_commands(document: Any) -> Iterable[str]:
    for line in _ci_execution_strings(document, checks=True):
        yield from _check_segments(line)


def _template_reports_test_cases(ctx: RepoContext, contract: dict[str, Any], doc: dict[str, Any]) -> bool:
    """模板接管单测并采集用例结果时返回 True。须显式启用，且能找到它接管的 go test。"""
    when = contract.get("test_result_when")
    if not when or any(doc.get(key) != value for key, value in when.items()) or doc.get("enable_codecov") is False:
        return False
    # ginkgo 用例不会被采集，直接依赖它的仓库不能据此确认结果。
    if any(re.search(r"(?m)^(?!.*//\s*indirect).*\bgithub\.com/onsi/ginkgo(?:/v2)?\s+v", read_text(ctx.repo / name))
           for name in ctx.tracked_files()
           if Path(name).name == "go.mod" and commands_detect.local_file(ctx.repo, name)):
        return False
    # 不写 commands 时，模板默认执行 go test。
    return "commands" not in doc or any(
        re.match(r"^go test(?:\s|$)", cmd) for _, cmd in _ci_reachable_commands(ctx, {contract["path"]: doc}))


def _ci_gate_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    ci_files, documents, _ = _ci_documents(ctx)
    docs = [
        name for name in ("AGENTS.md", "README.md", ".agentnative/mr-submission-guide.md")
        if (ctx.repo / name).is_file()
    ]
    docs_content = "\n".join(read_text(ctx.repo / name) for name in docs)
    quality_docs = re.search(r"(?i)代码质量|code quality|质量门禁|lint|dead.?code|coverage", docs_content)
    contracts = commands_detect.detect_codebase_template_contracts(ctx.repo)
    templates = {item["path"] for item in contracts if item.get("unit_test") is True}
    change_by_default = {item["path"] for item in contracts if "change" in item.get("default_triggers", [])}
    # A trigger in one workflow cannot turn another workflow's check into a gate.
    matching = []
    for path, doc in documents.items():
        commands = [cmd for line in _ci_check_commands(doc)
                    for _, _, cmd in _ci_package_commands(line, ctx.node_projects())]
        quality = bool(
            doc.get("coverage_config") or doc.get("check_deadcode") or doc.get("enable_test_report")
            or any(re.match(
                r"(?i)^(?:(?:make|mise run) )?(?:[\w.-]*lint|dead.?code|coverage|staticcheck|quality|"
                r"go vet|ruff check|biome check|(?:vue-)?tsc(?=.* --noEmit\b)|type-?check|tscheck)(?:[\s:._-]|$)", cmd,
            ) for cmd in commands)
        )
        if criterion == "C1":
            trigger = doc.get("trigger") or doc.get("on") or doc.get(True)
            # 模板默认由 MR 触发。自定义 commands 会替换模板默认的 go test，须另有实际检查。
            by_default = "trigger" not in doc and path in change_by_default
            runs_template_test = doc.get("template") == "go" and (not by_default or "commands" not in doc)
            if (trigger or by_default) and (quality or path in templates or runs_template_test or any(
                re.match(FRONTEND_TEST_COMMAND_PATTERN, cmd)
                or re.match(r"^(?:gotestsum|go test|cargo test|pytest|python3? -m (?:pytest|unittest)|"
                            r"(?:make|mise run) (?:test(?:[:._-]\w+)*|check|verify|unit|unittest))(?:\s|$)", cmd)
                for cmd in commands
            )):
                matching.append(path)
        elif quality_docs and quality:
            matching.append(path)
    label = "CI 门禁" if criterion == "C1" else "代码质量治理"
    return _binary_result(
        bool(matching),
        f"{label}规则及执行配置可定位。",
        f"未同时找到{label}规则和对应 CI 配置。",
        docs + (matching or ci_files), matching_pipelines=matching, execution="not_run",
    )


FRONTEND_TEST_COMMAND_PATTERN = (
    r"^(?:\S*/)?(jest|vitest|mocha|node --test)(?:\s|$)(?!list(?:\s|$))"
)

FRONTEND_REPORT_PATTERN = (
    r"(?:^|\s)(?:--coverage(?:=true)?(?!\s+false\b)|--json(?:=true)?|"
    r"--(?:reporters?|coverageReporters|testResultsProcessor)(?:=|\s+)\S+)(?:\s|$)"
)


def _ci_package_commands(command: str, projects: dict[str, dict]) -> Iterable[tuple[str, str, str]]:
    """保留直接命令，包管理器只展开显式调用的脚本，返回工作区、来源及命令。"""
    match = re.match(r"^(emo run-pnpm|emo|npm|pnpm|yarn) (.+)$", command)
    if not match:
        yield ".", "", command
        return
    args = match[2]
    selector = re.search(r"(?:^|\s)(?:--filter|--workspace|-F|-w)(?:=|\s+)(\S+)", args)
    if selector:
        args = (args[:selector.start()] + " " + args[selector.end():]).strip()
    script, _, options = args.removeprefix("run ").partition(" ")
    if match[1] == "npm" and not args.startswith("run ") and script != "test":
        return  # npm ci 不会执行名为 ci 的 package script。
    for directory, package in projects.items():
        if selector:
            if selector[1] not in (package.get("name"), directory, "./" + directory):
                continue
        elif directory != "." and not (match[1] == "emo" and args.startswith("run ")):
            continue
        scripts = commands_detect.node_scripts(package)
        for segment in _check_segments(scripts.get(script, "")):
            for cmd in _expand_package_script_command(segment, scripts):
                yield directory, f"{Path(directory) / 'package.json'}:scripts.{script}", f"{cmd} {options}".strip()


def _frontend_test_report_sources(
    ctx: RepoContext, projects: dict[str, dict], ci_tests: list[tuple[str, str, str, str]],
) -> list[str]:
    """只关联实际测试入口及其报告参数或同一工作区、同一测试框架的配置。"""
    sources = set()
    tests = list(ci_tests)
    for directory, package in projects.items():
        for name, body in commands_detect.node_scripts(package).items():
            for cmd in _check_segments(body):
                if re.match(FRONTEND_TEST_COMMAND_PATTERN, cmd):
                    tests.append(("", directory, f"{Path(directory) / 'package.json'}:scripts.{name}", cmd))
    for ci_path, directory, script, cmd in tests:
        runner = re.match(FRONTEND_TEST_COMMAND_PATTERN, cmd)[1]
        if runner == "node --test":
            output = re.search(r"\s--test-reporter(?:=|\s+)\S+", cmd)
        else:
            output = re.search(FRONTEND_REPORT_PATTERN, cmd)
        if not output and runner in ("jest", "vitest"):
            config = re.search(r"\s(?:--config|-c)(?:=|\s+)(\S+)", cmd)
            names = [config[1]] if config else [
                f"{runner}.config.{ext}" for ext in ("js", "cjs", "mjs", "ts", "json")
            ]
            for name in names:
                relative = str(Path(directory) / name)
                file = commands_detect.local_file(ctx.repo, relative)
                if not file:
                    continue
                text = re.sub(r"(?m)//.*$|/\*[\s\S]*?\*/", "", read_text(file))
                output = re.search(
                    r"""(?i)(?:^|[{,\s])["']?(?:collectCoverage["']?\s*:\s*true\b|"""
                    r"""(?:coverageReporters|reporters|testResultsProcessor)["']?\s*:\s*(?:\[[^\]]*?)?["']"""
                    r"""(?:jest-junit|junit|lcov|cobertura|clover|json)\b)""", text)
                if output:
                    sources.add(relative)
                    break
        if output:
            sources.update(path for path in (ci_path, script) if path)
    return sorted(sources)


def _go_ut_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    docs = sorted(set(
        _rule_docs(ctx)
        + [name for name in ("AGENTS.md", "README.md") if (ctx.repo / name).is_file()]
        + _routed_documents(ctx)
    ))
    ci_files, ci_documents, _ = _ci_documents(ctx)
    template_contracts = commands_detect.detect_codebase_template_contracts(ctx.repo)
    if criterion == "C1":
        # ASCII boundaries preserve Chinese phrases such as “编写UT时” but exclude
        # unrelated identifiers like route, utils and @ts-expect-error.
        matches = _matching_documents(ctx, docs, (
            r"前端|(?<![a-z0-9_])(?:Go|golang|JavaScript|TypeScript|Node\.?js|Jest|Vitest|Mocha)(?![a-z0-9_])",
            r"单元测试|单测|(?<![a-z0-9_])(?:unit[ -]tests?|UT)(?![a-z0-9_])",
            r"断言|表驱动|覆盖率|(?<![a-z0-9_-])(?:mocks?|fixtures?|coverage|assert(?:ions?)?|expect|"
            r"describe\(|it\(|test\()(?![a-z0-9_-])",
        ))
        return _binary_result(bool(matches), "存在完善的单元测试编写规范。",
                              "未发现同时覆盖受支持技术栈、单元测试和编写约定的规范。", docs,
                              matching_documents=matches)

    projects = ctx.node_projects()
    commands = [(name, cmd) for name, doc in ci_documents.items() for cmd in _ci_check_commands(doc)]
    ci_tests = [(name, directory, script, cmd) for name, line in commands
                for directory, script, cmd in _ci_package_commands(line, projects)
                if re.match(FRONTEND_TEST_COMMAND_PATTERN, cmd)]
    go_tests = {name for name, cmd in commands if re.match(r"^(?:go test|gotestsum)(?:\s|$)", cmd)}
    if criterion == "C2":
        valid = bool(
            ci_tests or go_tests
            or any(doc.get("template") == "go" or doc.get("enable_test_report") is True
                   for doc in ci_documents.values())
            or any(item.get("unit_test") is True for item in template_contracts)
        )
        ci_files += [script.split(":scripts.")[0] for _, _, script, _ in ci_tests if script]
        label = "单元测试"
        test_stack = "go_or_node"
    else:
        codebase_v2 = any(
            str(document.get("test_execution_version", "")).lower() == "v2"
            and isinstance(document.get("coverage_config"), dict)
            and (document.get("codecov_subproject_name")
                 or any("coverprofile" in line for line in _pipeline_strings(document)))
            for document in ci_documents.values()
        )
        frontend_report_sources = _frontend_test_report_sources(ctx, projects, ci_tests)
        if frontend_report_sources:
            ci_files = [source.split(":scripts.")[0] for source in frontend_report_sources]
        valid = bool(
            any(re.search(r"(?i)junit|test.?report|coverage.?report|gotestsum|enable_test_report|"
                          r"go\s+test\b.*-coverprofile(?:=|\s)", command)
                for name, command in commands if name in go_tests)
            or any(_pipeline_field_values(ci_documents[name], "junit") for name in go_tests)
            or frontend_report_sources
            or codebase_v2
            or any(item.get("test_result") is True
                   or _template_reports_test_cases(ctx, item, ci_documents.get(item["path"], {}))
                   for item in template_contracts)
        )
        label = "可判定测试结果输出"
        test_stack = "go_or_node"
    return _binary_result(valid, f"已定位{label}，未确认实际运行。", f"未发现{label}。", ci_files,
                          test_stack=test_stack, execution="not_run",
                          frontend_report_sources=(
                              frontend_report_sources if criterion == "C3" else None),
                          codebase_v2_coverage=codebase_v2 if criterion == "C3" else None)


def _release_pipeline_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    ci_files, ci_content = _ci_text(ctx)
    release = bool(re.search(
        r"(?i)release|deploy|publish|gitops|变更模板|spacex[^\n]{0,80}(?:change|template)",
        ci_content,
    ))
    if criterion == "C1":
        valid = release and bool(re.search(r"(?i)build|compile|docker|image|template", ci_content))
        label = "自动化构建发布流水线"
    else:
        valid = release and bool(re.search(r"(?i)tag|trigger|manual|change|push|gitops", ci_content))
        label = "发布流水线触发机制"
    return _binary_result(valid, f"CI 配置包含{label}。", f"CI 配置未发现{label}。", ci_files)


def _release_notes_automation(ctx: RepoContext) -> CheckResult:
    """识别实际的生成命令。普通历史查询和发布平台链接不能单独证明生成能力。"""
    def generator(cmd: str) -> bool:
        if "--help" in cmd.split() or "--version" in cmd.split():
            return False
        return bool(re.match(r"^(?:\S*/)?(?:git-cliff|conventional-changelog|git-chglog)(?:\s|$)", cmd)
                    or (cmd.startswith("gh release create ") and "--generate-notes" in cmd.split())
                    or (cmd.startswith("git log ") and ".." in cmd
                        and re.search(r"--(?:pretty|format)=.*%[hsHB]", cmd)))

    commands = _ci_command_segments(ctx)
    if any(generator(cmd) for cmd in commands):
        return ok("CI 中有生成变更摘要的命令。", _ci_documents(ctx)[0], execution="not_run")
    # 既有 CI 包装脚本须与调用路径对应，单独的文件名或任务名称不足以证明生成行为。
    for cmd in commands:
        parts = cmd.split()
        if not parts:
            continue
        index = 1 if parts[0] in {"bash", "sh", "node", "python", "python3"} else 0
        if len(parts) <= index:
            continue
        relative = parts[index].removeprefix("./")
        if Path(relative).suffix not in {".sh", ".py", ".js", ".ts"}:
            continue
        script = commands_detect.local_file(ctx.repo, relative)
        if script:
            body = read_text(script)
            if any(generator(line) for line in _shell_segments(body)) or re.search(
                    r"(?im)^\s*(?:await\s+)?(?:generate|build|write)[_-]?(?:changelog|release[_-]?notes?)\s*\(", body):
                return ok("CI 调用了发布说明生成脚本。", [relative], execution="not_run")
    sources = []
    for name, body in _makefile_targets(ctx).items():
        if re.search(r"(?i)release[-_]?notes?|changelog", name) and any(
                generator(cmd) for cmd in _shell_segments(body)):
            sources.extend(file for file in ("Makefile", "makefile", "GNUmakefile")
                           if commands_detect.local_file(ctx.repo, file))
    for name in ctx.tracked_files():
        if (re.search(r"(?i)(?:release[-_]?notes?|changelog)[\w.-]*\.sh$", name)
                and commands_detect.local_file(ctx.repo, name)
                and any(generator(cmd) for cmd in _shell_segments(read_text(ctx.repo / name)))):
            sources.append(name)
    if sources:
        return ok("发现可按需生成变更摘要的入口，未确认自动发布。", sources, execution="not_run")
    return bad("未发现可识别的发布说明生成入口。", [])


def _version_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    docs = [
        name for name in _tracked_markdown(ctx, "docs/rules/", "rules/")
    ] + [
        name for name in ("AGENTS.md", "README.md", ".agentnative/mr-submission-guide.md")
        if (ctx.repo / name).is_file()
    ]
    docs_content = "\n".join(read_text(ctx.repo / name) for name in docs)
    ci_files, ci_content = _ci_text(ctx)
    if criterion == "C1":
        valid = bool(re.search(r"(?i)版本管理|版本号|semantic version|semver|git tag|release version", docs_content))
        label = "版本管理规范"
    elif criterion == "C2":
        valid = bool(re.search(r"(?i)分支管理|目标分支|topic branch|feature branch|开发分支|release branch", docs_content))
        label = "分支管理规范"
    else:
        valid = bool(
            re.search(r"(?i)branch|分支", ci_content)
            and re.search(r"(?i)tag|版本|version", ci_content)
            and re.search(r"(?i)check|validate|verify|规则", ci_content)
        )
        label = "分支和 Tag 检查"
    return _binary_result(valid, f"已发现{label}。", f"未发现{label}。",
                          ci_files if criterion == "C3" else docs)


def _feature_flag_signals(ctx: RepoContext) -> tuple[list[str], list[str]]:
    code, gradual = [], []
    for name in ctx.tracked_files():
        if Path(name).suffix.lower() not in {".go", ".py", ".yaml", ".yml", ".json", ".toml"}:
            continue
        path = ctx.repo / name
        try:
            if not path.is_file() or path.stat().st_size > 512_000:
                continue
        except OSError:
            continue
        content = read_text(path)
        if re.search(r"(?i)feature.?flag|feature.?toggle|特性开关|灰度开关|灰度配置", content):
            code.append(name)
            if re.search(r"(?i)region|集群|批次|比例|百分比|白名单|allow.?list|逐步|灰度", content):
                gradual.append(name)
    return list(dict.fromkeys(code)), list(dict.fromkeys(gradual))


def _feature_flag_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    signals, gradual = _feature_flag_signals(ctx)
    valid = bool(signals if criterion == "C1" else gradual)
    label = "发布特性开关" if criterion == "C1" else "特性开关逐步开放机制"
    return _binary_result(valid, f"仓库中存在{label}证据。", f"仓库中未发现{label}证据。",
                          signals, gradual_evidence=gradual)


def _release_exit_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    errors = {}
    if ctx._evidence_sources is not None:
        reports, errors = ctx.document_candidates(["docs/**/*.md"])
    else:
        reports = [name for name in _tracked_markdown(ctx, "docs/")
                   if re.search(r"准出|验收|release.?report|acceptance", name, re.I)]
    patterns = {
        "C1": r"交付特性|特性列表|功能列表|需求列表",
        "C2": r"测试报告|测试结果|验证结果|test report",
        "C3": r"交付件|制品|artifact|镜像|MR|commit",
        "C4": r"特性开关|灰度开关|操作指导|操作步骤|变更步骤",
        "C5": r"回滚策略|回滚指导|回滚步骤|回滚方案|回滚方法|rollback",
    }
    matches = _document_policy_matches(ctx, {"prose_only": True, "exclude_blockquotes": True}, reports, (patterns[criterion],))
    if not matches and errors:
        return CheckResult("unknown", "准出记录指定来源无法读取，需核验；不据此判断平台没有报告。",
                           list(dict.fromkeys([*reports, *errors])),
                           {"source_errors": errors, "matching_reports": [], "execution": "not_run", "pending_verification": True})
    labels = {
        "C1": "交付特性列表", "C2": "测试报告", "C3": "交付件列表",
        "C4": "特性开关与操作指导", "C5": "特性和版本回滚策略",
    }
    missing = criterion == "C2" and any(re.search(r"尚未测试|未执行测试|未开展测试|testing not performed", _document_prose(ctx, name, exclude_blockquotes=True), re.I) for name in reports)
    if criterion == "C2" and (not matches or missing):
        return CheckResult("failed" if missing else "unknown",
                           "所选材料明确记录未执行测试。" if missing else "尚未取得测试结果证据；可引用仓库外报告，不据此判断未测试。",
                           reports, {"pending_verification": True, "source_errors": errors,
                                     "execution": "not_run", "approval": "not_evaluated"})
    return _binary_result(
        bool(matches),
        f"准出评审报告包含{labels[criterion]}。",
        f"本次可读取的准出材料未提供{labels[criterion]}；未配置的平台记录不据此判定不存在。",
        reports,
        matching_reports=matches, source_errors=errors, execution="not_run", approval="not_evaluated",
    )


def _logging_criterion(ctx: RepoContext, criterion: str) -> CheckResult:
    if criterion == "C1":
        catalog = ctx.catalog or load_catalog(distribution.ROOT)
        check = next(item for item in catalog["checks"] if item["id"] == "L2-OPS-OBS-001")
        definition = next(item for item in check["criteria"] if item["id"] == "C1")
        applicability = definition.get("applicability", {"status": "unknown", "reason": "未确认适用的审计要求", "basis": "未提供"})
        detail = {"applicability": applicability, "pending_verification": True,
                  "execution": "not_run", "approval": "not_evaluated"}
        if applicability["status"] == "not_applicable":
            return CheckResult("not_applicable", f"审计留存不适用声明：{applicability['reason']}；依据：{applicability['basis']}。不表示工具批准审计例外。", [], detail)
        if applicability["status"] != "applicable":
            return CheckResult("unknown", "审计留存适用性待核验，不据此判断日志能力缺失；作为补充评估保留。", [], detail)
        policy = definition.get("retention_policy")
        if not policy:
            return CheckResult("unknown", "已声明审计适用，但未提供实际留存阈值及政策依据。", [], detail)
        detail["retention_policy"] = policy
        reports, errors = ctx.document_candidates([])
        detail["source_errors"] = errors
        # 明确区分实际配置与政策阈值；一般的“留存要求”不作为实际配置。
        values = []
        pattern = check["audit_detection"]["retention_pattern"]
        for name in reports:
            text = _document_prose(ctx, name, exclude_blockquotes=True)
            values.extend(float(a or b) for a, b in re.findall(pattern, text, re.I))
        unique = set(values)
        detail["observed_retention_months"] = sorted(unique)
        if len(unique) != 1:
            legacy = ".agentnative/evidence/log-retention.json"
            paths = reports + ([legacy] if (ctx.repo / legacy).is_file() else [])
            return CheckResult("unknown", "未取得唯一可判定的实际留存配置；自填合规 JSON、政策阈值或不可读来源不能代替平台证据。", paths, detail)
        months = unique.pop()
        met = months > policy["minimum_months"] if policy["comparison"] == "gt" else months >= policy["minimum_months"]
        return CheckResult("passed" if met else "failed",
                           f"所选材料显示实际留存 {months:g} 个月，{'满足' if met else '不满足'}声明的留存阈值；未核验平台实时配置或人工批准。",
                           reports, detail)
    rules = sorted(set(_tracked_markdown(ctx, "rules/", "docs/rules/")) | set(_routed_documents(ctx)))
    matches = _matching_documents(
        ctx, rules, (r"日志|logging", r"脱敏|redact|mask", r"结构化|structured"),
    )
    return _binary_result(
        bool(matches),
        "研发日志规范同时覆盖脱敏和结构化要求。",
        "未发现同时覆盖日志脱敏和结构化要求的研发日志规范。",
        rules,
        matching_documents=matches,
    )


def _register_criterion_family(handler: Callable[[RepoContext, str], CheckResult],
                               check_id: str, criteria: Iterable[str]) -> None:
    for criterion in criteria:
        detector_id = f"{check_id}-{criterion}"

        def invoke(ctx: RepoContext, selected: str = criterion) -> CheckResult:
            return handler(ctx, selected)

        DETECTORS[detector_id] = invoke


DETECTORS["L2-BASE-CONTEXT-002-C4"] = _readme_executable
_register_criterion_family(_architecture_criterion, "L2-DESIGN-ARCH-001", ("C1", "C2", "C3"))
_register_criterion_family(_decision_criterion, "L2-DESIGN-DECISION-001", ("C1", "C2", "C3"))
_register_criterion_family(_owner_criterion, "L2-DESIGN-OWNER-001", ("C1", "C2", "C3"))
_register_criterion_family(_rules_criterion, "L2-DESIGN-RULES-001", ("C1", "C2", "C3"))
_register_criterion_family(_api_criterion, "L2-DESIGN-API-001", ("C1", "C2", "C3"))
DETECTORS["L4-TEST-EFFECT-001-C1"] = _dast_dynamic_scan_criterion
_register_criterion_family(_bootstrap_criterion, "L2-CODE-ENV-002", ("C1", "C2"))
_register_criterion_family(_dependency_criterion, "L2-CODE-ENV-003", ("C1", "C2", "C3"))
_register_criterion_family(_static_check_criterion, "L2-CODE-STATIC-001", ("C1", "C2", "C3", "C4"))
_register_criterion_family(_ignore_build_artifacts, "L2-CODE-STATIC-002", ("C2", "C3"))
_register_criterion_family(_merge_criterion, "L2-CODE-MERGE-001", ("C1", "C2", "C3"))
DETECTORS["L2-TEST-EFFECT-001-C1"] = _unit_tests_present
_register_criterion_family(_ci_gate_criterion, "L2-TEST-EFFECT-002", ("C1", "C2"))
_register_criterion_family(_go_ut_criterion, "L2-TEST-EFFECT-003", ("C1", "C2", "C3"))
_register_criterion_family(_release_pipeline_criterion, "L2-RELEASE-AUTO-001", ("C1", "C2"))
DETECTORS["L2-RELEASE-AUTO-002-C1"] = _release_notes_automation
DETECTORS["L3-TEST-EFFECT-001-C1"] = _ci_timing
_register_criterion_family(_version_criterion, "L2-RELEASE-AUTO-003", ("C1", "C2", "C3"))
_register_criterion_family(_feature_flag_criterion, "L2-RELEASE-GRAY-001", ("C1", "C2"))
_register_criterion_family(_release_exit_criterion, "L2-RELEASE-GRAY-003", ("C1", "C2", "C3", "C4", "C5"))
_register_criterion_family(_logging_criterion, "L2-OPS-OBS-001", ("C1", "C2"))
