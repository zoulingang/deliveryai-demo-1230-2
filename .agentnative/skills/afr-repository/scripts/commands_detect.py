#!/usr/bin/env python3
"""从真实仓库的构建入口推断标准命令。

只读取仓库中已有的事实（Makefile、package.json、pyproject.toml 等），
不猜测未声明的命令。每条结果都带 source 溯源和 confidence 置信度。
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import unquote, urlsplit

STANDARD_COMMANDS = ("bootstrap", "build", "test", "lint", "verify", "security-check", "release-check")

# 置信度排序：仓库自定义聚合入口 > 生态脚本 > 生态默认约定
CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(_read(path) or "{}")
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _load_toml(path: Path) -> dict[str, Any]:
    content = _read(path)
    if not content:
        return {}
    try:
        import tomllib
    except ImportError:
        return {}
    try:
        return tomllib.loads(content)
    except Exception:  # noqa: BLE001 - tomllib 的异常类型随版本变化
        return {}


def candidate(operation: str, argv: list[str], source: str, confidence: str) -> dict[str, Any]:
    return {"operation": operation, "argv": argv, "source": source, "confidence": confidence}


def command_text(argv: list[str]) -> str:
    """Shell 包装保留参数边界；其他入口保持既有展示。"""
    return shlex.join(argv) if len(argv) >= 2 and argv[0] in ("sh", "bash") and argv[1] == "-c" else " ".join(argv)


# --- 各生态的探测器 ---------------------------------------------------------

#: 标准操作 -> 该操作在生态脚本里的常见别名，按优先级排列。
ALIASES: dict[str, tuple[str, ...]] = {
    "bootstrap": ("bootstrap", "setup", "install-dev", "install", "deps", "init", "init_env"),
    "build": ("build", "compile", "dist"),
    "test": ("test", "tests", "unit", "unittest", "test-unit", "unit-test"),
    "lint": ("lint", "check", "fmt-check", "format-check", "style"),
    "verify": ("verify", "ci", "validate", "all", "check", "test", "test:ci"),
    "security-check": ("security-check", "security", "audit", "sast"),
    "release-check": ("release-check", "release_check", "release-dry-run", "package"),
}

EMO_CONFIG_PATTERNS = ("emo.config.*", ".emorc*", "emo.yaml", "emo.yml")


def _unsafe_target(name: str) -> bool:
    # 复合名称只能作为静态线索，避免把有副作用的任务推荐为验证命令。
    return bool(re.search(r"(?i)(?:^|[-_:.])(?:deploy|publish|release|delete|destroy|remove|drop|push|purge|uninstall|rollback)(?:$|[-_:.])", name))


def _match_alias(operation: str, available: dict[str, Any] | set[str]) -> str | None:
    """按别名优先级在已声明的目标/脚本中找第一个命中的名字。

    先精确命中；再接受以别名开头的复合目标（如 test-unit、lint-diff），
    避免仓库必须把真实入口改名为 test 才能被识别。
    """
    for alias in ALIASES[operation]:
        if alias in available:
            return alias
    ordered = sorted(name for name in available if not _unsafe_target(name))
    for alias in ALIASES[operation]:
        for name in ordered:
            if name.startswith((f"{alias}-", f"{alias}_", f"{alias}:")):
                return name
    return None


def local_file(repo: Path, relative: str, *, allow_directory: bool = False) -> Path | None:
    """只接受仓库内普通文件；不穿过符号链接或嵌套 Git 仓库。"""
    root = repo.resolve()
    path = root / relative
    try:
        parts = path.relative_to(root).parts
        if any(part in ("..", ".git") for part in parts):
            return None
        current = root
        for part in parts:
            current /= part
            if current.is_symlink() or (current.is_dir() and (current / ".git").exists()):
                return None
        return path if path.is_file() or (allow_directory and path.is_dir()) else None
    except (OSError, ValueError):
        return None


def shell_operations(content: str) -> set[str]:
    """识别简单 shell 命令段的实际操作，不把 echo、注释或名称当执行证据。"""
    patterns = {
        "build": r"(?:go\s+build|cargo\s+build|(?:npm|pnpm|yarn|emo)\s+(?:run\s+)?build|"
                 r"python3?\s+-m\s+build|(?:mvn|gradle|gradlew|\./gradlew)\s+(?:package|assemble|build))\b",
        "test": r"(?:go\s+test|cargo\s+test|pytest|python3?\s+-m\s+(?:pytest|unittest)|"
                r"node\s+--test|jest|vitest|"
                r"(?:npm|pnpm|yarn|emo)\s+(?:run\s+)?(?:test|unit|unittest))\b",
        "bootstrap": r"(?:go\s+(?:mod\s+download|install)|(?:npm|pnpm|yarn)\s+(?:ci|install)|"
                     r"emo\s+(?:i|install)|"
                     r"python3?\s+-m\s+pip\s+install|uv\s+sync|mise\s+install)\b",
    }
    found = set()
    for line in content.splitlines():
        if line.lstrip().startswith("#"):
            continue
        try:
            lexer = shlex.shlex(line.strip().lstrip("@+-"), posix=True, punctuation_chars=";&|")
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            continue
        segments: list[list[str]] = [[]]
        for token in tokens:
            if token in ("&&", "||", ";", "|"):
                segments.append([])
            else:
                segments[-1].append(token)
        for segment in segments:
            command = " ".join(segment)
            for operation, pattern in patterns.items():
                if re.match(pattern, command):
                    found.add(operation)
    return found


def detect_shell(repo: Path) -> list[dict[str, Any]]:
    """读取约定入口目录中的 shell 脚本正文，不执行脚本。"""
    paths = [*repo.glob("*.sh"), *repo.glob("scripts/*.sh"), *repo.glob("build/*.sh")]
    scripts: dict[str, set[str]] = {}
    for path in sorted(paths):
        relative = path.relative_to(repo).as_posix()
        safe = local_file(repo, relative)
        if safe is not None:
            scripts[relative] = shell_operations(_read(safe))
    # 文档同时提供全量入口与模块示例时，默认命令保留全量范围；证据仍保留所有参数。
    found = sorted(_documented_shell_candidates(repo, scripts),
                   key=lambda item: len(item["argv"]) - (2 if item["argv"][0] in ("sh", "bash") else 1))
    for relative, operations in scripts.items():
        for operation in sorted(operations):
            found.append(candidate(operation, ["bash", relative], relative, "medium"))
    return found


def _documented_shell_candidates(repo: Path, scripts: dict[str, set[str]]) -> list[dict[str, Any]]:
    """关联实际脚本与文档中的 sh/bash/直接调用，保留参数，不执行命令。"""
    found = []
    for name in ("AGENTS.md", "README.md"):
        safe = local_file(repo, name)
        if safe is None:
            continue
        fence, comment, directory = None, False, "."
        for line in _read(safe).splitlines():
            if "<!--" in line:
                comment = True
            if comment:
                if "-->" in line:
                    comment = False
                continue
            stripped = line.strip()
            marker = re.match(r"^(`{3,}|~{3,})", stripped)
            if marker:
                fence = marker[1][0] if fence is None else None
                directory = "."
                continue
            for fragment in ([stripped] if fence else re.findall(r"`([^`]+)`", line)):
                try:
                    lexer = shlex.shlex(fragment, posix=True, punctuation_chars=";&|")
                    lexer.whitespace_split = True
                    lexer.commenters = "#"
                    tokens = list(lexer)
                except ValueError:
                    continue
                if not tokens:
                    continue
                # 不从条件、管道或动态命令推断脚本入口。
                if any(re.search(r"\$[\w{(]|[`<>|;&\n]", token) for token in tokens):
                    if tokens[0] == "cd":
                        directory = ""
                    continue
                if len(tokens) == 2 and tokens[0] == "cd":
                    path = Path(directory) / tokens[1]
                    directory = "" if path.is_absolute() or ".." in path.parts else path.as_posix()
                    continue
                if directory != ".":
                    continue
                interpreter = tokens[0] in ("sh", "bash")
                if interpreter:
                    if len(tokens) < 2 or tokens[1].startswith("-"):
                        continue
                    script = tokens[1]
                elif tokens[0].startswith("./"):
                    script = tokens[0]
                else:
                    continue
                path = Path(script)
                if path.is_absolute() or ".." in path.parts:
                    continue
                relative = path.as_posix()
                if relative not in scripts:
                    continue
                if not interpreter and not os.access(repo / relative, os.X_OK):
                    continue
                for operation in sorted(scripts[relative]):
                    item = candidate(operation, tokens, relative, "medium")
                    item["documented_in"] = [name]
                    found.append(item)
    return found


def build_entrypoints(repo: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """构建证据沿本地文档和模块展开；Git submodule 独立读取，绝不执行构建。"""
    repo = repo.resolve()
    scopes: dict[str, Path] = {".": repo}
    limits: list[str] = []
    inspected = 0
    markers = {"go.mod", "Makefile", "makefile", "GNUmakefile", "package.json", "Cargo.toml",
               "pom.xml", "build.gradle", "build.gradle.kts", "mise.toml", "pyproject.toml"}
    for directory, directories, files in os.walk(repo):
        base = Path(directory)
        directories[:] = sorted(name for name in directories
                                if name not in IGNORED_DIRS and not (base / name).is_symlink()
                                and not (base / name / ".git").exists())
        relative = base.relative_to(repo).as_posix()
        if relative != "." and markers.intersection(files):
            scopes[relative] = base
        inspected += len(files)
        if inspected >= 20000 or len(scopes) >= 64:
            limits.append("module discovery limit")
            break
    submodules: list[dict[str, str]] = []
    declared = detect_submodules(repo) if local_file(repo, ".gitmodules") else []
    links: dict[str, str] = {}
    if declared:
        if (repo / ".git").exists():
            try:
                result = subprocess.run(["git", "-C", str(repo), "ls-files", "--stage", "-z"],
                                        capture_output=True, text=True, timeout=20, check=False)
                if result.returncode:
                    limits.append("submodule index unavailable")
                else:
                    for line in result.stdout.split("\0"):
                        if "\t" not in line:
                            continue
                        metadata, path = line.split("\t", 1)
                        fields = metadata.split()
                        if len(fields) == 3 and fields[0] == "160000" and fields[2] == "0":
                            links[path] = fields[1]
            except (OSError, subprocess.TimeoutExpired):
                limits.append("submodule index unavailable")
        else:
            limits.append("submodule index unavailable")
        # gitlink 内容不可作为普通目录扫描；只有确认检出的子模块可建立独立作用域。
        scopes = {scope: root for scope, root in scopes.items()
                  if not any(scope == path or scope.startswith(path + "/") for path in links)}
        for path in declared:
            if len(scopes) >= 64:
                limits.append("submodule discovery limit")
                break
            if path not in links:
                continue
            record = {"path": path, "revision": links[path], "status": "unknown"}
            submodules.append(record)
            parts = Path(path).parts
            if Path(path).is_absolute() or ".." in parts or not parts:
                continue
            current = repo
            unsafe = False
            for index, part in enumerate(parts):
                current /= part
                if (part in IGNORED_DIRS or current.is_symlink()
                        or index < len(parts) - 1 and (current / ".git").exists()):
                    unsafe = True
                    break
            if unsafe or not (current / ".git").exists():
                continue
            try:
                head = subprocess.run(["git", "-C", str(current), "rev-parse", "HEAD"],
                                      capture_output=True, text=True, timeout=20, check=False)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if head.returncode or head.stdout.strip() != links[path]:
                continue
            record["status"] = "checked_out"
            scopes[path] = current
    # 文档有独立的执行目录：根指南默认仓库根目录，模块 README 默认模块目录。
    documents: dict[str, tuple[str, str]] = {}
    linked_sources: list[tuple[str, str, str]] = []
    queue = [(directory, name, 0) for directory in scopes
             for name in ("AGENTS.md", "README.md", "CONTRIBUTING.md", "docs/README.md",
                          "docs/environments/development/README.md")]
    seen = set()
    while queue:
        scope, relative, depth = queue.pop(0)
        key = (scope, relative)
        if key in seen:
            continue
        seen.add(key)
        root = scopes[scope]
        safe = local_file(root, relative)
        if safe is None:
            continue
        if len(documents) >= 64 or safe.stat().st_size > 256 * 1024:
            limits.append("documentation read limit")
            continue
        name = relative if scope == "." else f"{scope}/{relative}"
        content = _read(safe)
        documents.setdefault(name, (scope, content))
        for link in re.findall(r"(?<!!)\]\(([^)\s]+)", content):
            parsed = urlsplit(link)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            target = Path(os.path.normpath(str(Path(relative).parent / unquote(parsed.path)))).as_posix()
            if scope == "." and any(target == path or target.startswith(path + "/") for path in links):
                continue
            linked = local_file(root, target)
            if linked is None:
                continue
            if linked.suffix.lower() == ".md":
                if depth < 3:
                    queue.append((scope, target, depth + 1))
                elif (scope, target) not in seen:
                    limits.append("documentation link depth limit")
            else:
                linked_sources.append((scope, target, name))
    candidates: dict[str, list[dict[str, Any]]] = {}
    for scope, root in scopes.items():
        # 模块作为独立命令作用域，保留既有构建器语义。
        candidates[scope] = [
            item for item in documentation_candidates(root) if item["operation"] == "build"
            and not (scope == "." and any(item["source"].split(":", 1)[0] == path
                     or item["source"].split(":", 1)[0].startswith(path + "/") for path in links))
        ]
    entries = []

    def add(scope: str, argv: list[str], source: str, document: str) -> None:
        command = argv if scope == "." else ["sh", "-c", f"cd {shlex.quote(scope)} && {shlex.join(argv)}"]
        entries.append({"command": command_text(command),
                        "source": source if scope == "." else f"{scope}/{source}",
                        "documented_in": [document]})

    def match(scope: str, tokens: list[str], document: str) -> None:
        if scope not in scopes or not tokens:
            return
        root = scopes[scope]
        # 脚本可位于文档明确引用的任意本仓库目录，不能仅凭名字推断构建。
        interpreter = len(tokens) >= 2 and tokens[0] in ("sh", "bash") and not tokens[1].startswith("-")
        script = tokens[1] if interpreter else tokens[0] if tokens[0].startswith("./") else ""
        if script:
            normalized = Path(script).as_posix()
            if scope == "." and any(normalized == path or normalized.startswith(path + "/") for path in links):
                return
            safe = local_file(root, script)
            if safe and (interpreter or os.access(safe, os.X_OK)) and "build" in shell_operations(_read(safe)):
                add(scope, tokens, Path(script).as_posix(), document)
            return
        if tokens[:2] == ["go", "build"] and local_file(root, "go.mod"):
            add(scope, tokens, "go.mod", document)
            return
        for item in candidates[scope]:
            if tokens == item["argv"]:
                add(scope, tokens, item["source"], document)

    for scope, items in candidates.items():
        for item in items:
            for document in item.get("documented_in", []):
                add(scope, item["argv"], item["source"],
                    document if scope == "." else f"{scope}/{document}")
    for document, (default_scope, content) in documents.items():
        directory, fence, comment = default_scope, None, False
        for line in content.splitlines():
            if "<!--" in line:
                comment = True
            if comment:
                if "-->" in line:
                    comment = False
                continue
            stripped = line.strip()
            marker = re.match(r"^(`{3,}|~{3,})", stripped)
            if marker:
                fence = marker[1][0] if fence is None else None
                directory = default_scope
                continue
            fragments = [stripped] if fence else re.findall(r"`([^`]+)`", line) or [stripped]
            for fragment in fragments:
                try:
                    lexer = shlex.shlex(fragment, posix=True, punctuation_chars=";&|")
                    lexer.whitespace_split = True
                    lexer.commenters = "#"
                    tokens = list(lexer)
                except ValueError:
                    continue
                if not tokens:
                    continue
                if any(re.search(r"\$[\w{(]|[`<>|\n]", token) or token in ("||", ";", "|")
                       for token in tokens):
                    if tokens[0] == "cd":
                        directory = ""
                    continue
                if tokens[0] == "cd":
                    if len(tokens) >= 2:
                        target = Path(directory) / tokens[1]
                        directory = "" if target.is_absolute() or ".." in target.parts else target.as_posix()
                    if len(tokens) > 3 and tokens[2] == "&&":
                        match(directory, tokens[3:], document)
                    continue
                if "&&" in tokens:
                    continue
                if tokens[0] == "make" and len(tokens) >= 4 and tokens[1] == "-C":
                    target = Path(directory) / tokens[2]
                    if not target.is_absolute() and ".." not in target.parts:
                        match(target.as_posix(), ["make", *tokens[3:]], document)
                    continue
                match(directory, tokens, document)
    for scope, relative, document in linked_sources:
        if relative.endswith(".sh") and "build" in shell_operations(_read(scopes[scope] / relative)):
            add(scope, ["bash", relative], relative, document)
        for item in candidates[scope]:
            if item["source"].split(":", 1)[0] == relative:
                add(scope, item["argv"], item["source"], document)
    deduped: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in entries:
        key = (entry["command"], entry["source"])
        if key not in deduped:
            deduped[key] = entry
        else:
            deduped[key]["documented_in"] = sorted(set(deduped[key]["documented_in"] + entry["documented_in"]))
    scope = {"documents": list(documents), "module_paths": list(scopes),
             "submodules": submodules, "limits": sorted(set(limits)),
             "execution": "not_run"}
    return list(deduped.values()), scope


def detect_make(repo: Path, *, verified_only: bool = False) -> list[dict[str, Any]]:
    makefile = next((repo / name for name in ("Makefile", "makefile", "GNUmakefile") if (repo / name).is_file()), None)
    if makefile is None:
        return []
    if local_file(repo, makefile.name) is None:
        return []
    bodies: dict[str, str] = {}
    dependencies: dict[str, list[str]] = {}
    current = None
    for line in _read(makefile).splitlines():
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*:(?![=])(.*)", line)
        if match:
            current = match[1]
            bodies.setdefault(current, "")
            dependencies.setdefault(current, []).extend(match[2].split("#", 1)[0].split())
        elif current and line[:1].isspace():
            bodies[current] += line + "\n"
        elif line and not line.startswith("#"):
            current = None
    targets = set(bodies)
    operations = {name: shell_operations(body) for name, body in bodies.items()}
    # 简单前置目标的聚合，定点传播也能处理循环，不运行 make 或展开变量。
    for _ in range(len(targets)):
        changed = False
        for name, deps in dependencies.items():
            inherited = set().union(*(operations.get(dep, set()) for dep in deps))
            if not inherited <= operations[name]:
                operations[name].update(inherited)
                changed = True
        if not changed:
            break
    found = []
    for operation in (() if verified_only else STANDARD_COMMANDS):
        target = _match_alias(operation, targets)
        if target and not (operation == "verify" and target == "all"
                           and operations[target] == {"build"}):
            found.append(candidate(operation, ["make", target], f"{makefile.name}:{target}", "high"))
    for name, detected in operations.items():
        if name.startswith("."):
            continue
        for operation in sorted(detected):
            # 静态审阅保留有构建配方或构建依赖的发布目标，不能据此推断测试入口。
            if operation != "build" and _unsafe_target(name):
                continue
            if not any(item["operation"] == operation and item["argv"] == ["make", name] for item in found):
                found.append(candidate(operation, ["make", name], f"{makefile.name}:{name}", "high"))
    return found


def detect_mise(repo: Path) -> list[dict[str, Any]]:
    """从 mise.toml 的工具和任务声明中识别仓库命令入口。"""
    config = _load_toml(repo / "mise.toml")
    tasks = config.get("tasks") if isinstance(config.get("tasks"), dict) else {}
    found: list[dict[str, Any]] = []
    for task_name, definition in tasks.items():
        if not isinstance(definition, dict):
            continue
        aliases = definition.get("alias", [])
        aliases = [aliases] if isinstance(aliases, str) else aliases if isinstance(aliases, list) else []
        names = [str(task_name), *(str(alias) for alias in aliases if isinstance(alias, str))]
        for operation in STANDARD_COMMANDS:
            for name in names:
                if name not in ALIASES[operation]:
                    continue
                # build:all is a build aggregate, not evidence of a verify task.
                if operation == "verify" and ":" in str(task_name) and name == "all":
                    continue
                found.append(candidate(operation, ["mise", "run", name],
                                       f"mise.toml:tasks.{task_name}", "medium"))
    tools = config.get("tools")
    if isinstance(tools, dict) and tools:
        found.append(candidate("bootstrap", ["mise", "install"], "mise.toml:[tools]", "medium"))
    return found


def detect_just(repo: Path) -> list[dict[str, Any]]:
    justfile = next((repo / name for name in ("justfile", "Justfile", ".justfile") if (repo / name).is_file()), None)
    if justfile is None:
        return []
    recipes = set(re.findall(r"^([A-Za-z0-9_-]+)\s*(?:[A-Za-z0-9_\-= ]*)?:(?!=)", _read(justfile), re.MULTILINE))
    return [
        candidate(operation, ["just", recipe], f"{justfile.name}:{recipe}", "high")
        for operation in STANDARD_COMMANDS
        if (recipe := _match_alias(operation, recipes))
    ]


def detect_task(repo: Path) -> list[dict[str, Any]]:
    taskfile = next(
        (repo / name for name in ("Taskfile.yml", "Taskfile.yaml", "taskfile.yml") if (repo / name).is_file()), None
    )
    if taskfile is None:
        return []
    content = _read(taskfile)
    body = content.split("tasks:", 1)[1] if "tasks:" in content else ""
    tasks = set(re.findall(r"^\s{2}([A-Za-z0-9_-]+):\s*$", body, re.MULTILINE))
    return [
        candidate(operation, ["task", name], f"{taskfile.name}:{name}", "high")
        for operation in STANDARD_COMMANDS
        if (name := _match_alias(operation, tasks))
    ]


def node_projects(repo: Path, *, strict: bool = False) -> dict[str, dict]:
    """按工作区配置枚举包。锁文件不能反过来决定应检查哪些项目。"""
    import yaml

    def read(relative: str) -> dict:
        path = local_file(repo, relative)
        try:
            if path:
                raw = path.read_text(encoding="utf-8")
                obj = yaml.safe_load(raw) if relative.endswith(".yaml") else json.loads(raw)
                if isinstance(obj, dict):
                    return obj
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            pass
        raise ValueError(f"无法读取工作区配置 {relative}")

    projects = {}
    try:
        if (repo / "package.json").exists():
            projects["."] = read("package.json")
        patterns = projects.get(".", {}).get("workspaces", [])
        if isinstance(patterns, dict):
            patterns = patterns.get("packages")
        if (repo / "pnpm-workspace.yaml").exists():
            patterns = read("pnpm-workspace.yaml").get("packages", patterns)
        elif not patterns and (repo / "eden.monorepo.json").exists():
            patterns = read("eden.monorepo.json").get("packages", [])
        if not isinstance(patterns, list):
            raise ValueError("工作区 packages 必须为列表")
        include, exclude = [], []
        max_depth = 0
        for raw in patterns:
            value = raw.get("path") if isinstance(raw, dict) else raw
            if not isinstance(value, str) or not value:
                raise ValueError("工作区路径无效")
            negative = value.startswith("!")
            pattern = value.removeprefix("!").removeprefix("./").rstrip("/")
            if pattern == ".":
                continue
            if (not pattern or pattern.startswith("/") or ".." in pattern.split("/")
                    or any(char in pattern for char in "{}[]\\\x00")):
                raise ValueError("工作区路径超出可解析范围")
            (exclude if negative else include).append(glob_regex(pattern + "/package.json"))
            if not negative:
                max_depth = max(max_depth, float("inf") if "**" in pattern else len(pattern.split("/")))
        if not include:
            return projects

        def unreadable(error: OSError) -> None:
            raise ValueError("工作区目录不可读") from error

        for directory, children, files in os.walk(repo, onerror=unreadable):
            base = Path(directory)
            scope = base.relative_to(repo)
            children[:] = [] if len(scope.parts) >= max_depth else sorted(
                name for name in children if name not in IGNORED_DIRS
                and not (base / name).is_symlink() and not (base / name / ".git").exists()
            )
            if not scope.parts or "package.json" not in files:
                continue
            relative = (scope / "package.json").as_posix()
            if any(p.match(relative) for p in include) and not any(p.match(relative) for p in exclude):
                try:
                    projects[scope.as_posix()] = read(relative)
                except ValueError:
                    if strict:
                        raise
    except ValueError:
        if strict:
            raise
    return projects


def node_runner(repo: Path) -> list[str]:
    """按 lockfile 判定包管理器；找不到时回退 npm。"""
    if (repo / "pnpm-lock.yaml").is_file():
        return ["pnpm", "run"]
    if (repo / "yarn.lock").is_file():
        return ["yarn"]
    if (repo / "bun.lockb").is_file() or (repo / "bun.lock").is_file():
        return ["bun", "run"]
    return ["npm", "run"]


def detect_node(repo: Path) -> list[dict[str, Any]]:
    package = _load_json(repo / "package.json")
    if not package:
        return []
    scripts = package.get("scripts")
    scripts = scripts if isinstance(scripts, dict) else {}
    runner = node_runner(repo)
    found = []
    for operation in STANDARD_COMMANDS:
        name = _match_alias(operation, scripts)
        if name:
            found.append(candidate(operation, [*runner, name], f"package.json:scripts.{name}", "medium"))
    if "bootstrap" not in {item["operation"] for item in found}:
        install = {"pnpm": ["pnpm", "install"], "yarn": ["yarn", "install"], "bun": ["bun", "install"]}.get(
            runner[0], ["npm", "ci" if (repo / "package-lock.json").is_file() else "install"]
        )
        found.append(candidate("bootstrap", install, f"package.json:{runner[0]}-install", "low"))
    return found


def emo_source(repo: Path, package: dict[str, Any], *, eden: bool = True) -> str | None:
    """要求真实声明。只在 README 中提及 emo 或只有 pnpm 锁文件都不够。"""
    dependency_groups = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
    if any(isinstance(package.get(group), dict) and any(
            name == "emo" or name.startswith(("@byted/emo", "@ies/emo")) or (eden and name == "@ies/eden-monorepo")
            for name in package[group]) for group in dependency_groups):
        return "package.json"
    if eden and (path := local_file(repo, "eden.monorepo.json")):
        config = _load_json(path)
        settings = config.get("config")
        if ((isinstance(settings, dict) and settings.get("edenMonoVersion"))
                or (isinstance(config.get("packages"), list) and config["packages"])):
            return path.name
    return next((path.name for pattern in EMO_CONFIG_PATTERNS for path in sorted(repo.glob(pattern))
                 if local_file(repo, path.name)), None)


def emo_enabled(repo: Path, package: dict[str, Any] | None = None) -> bool:
    package = package if package is not None else _load_json(repo / "package.json")
    return emo_source(repo, package, eden=False) is not None


def detect_emo(repo: Path) -> list[dict[str, Any]]:
    package = _load_json(repo / "package.json")
    if not emo_enabled(repo, package):
        return []
    scripts = package.get("scripts")
    scripts = scripts if isinstance(scripts, dict) else {}
    found = []
    for operation in STANDARD_COMMANDS:
        name = _match_alias(operation, scripts)
        if not name:
            continue
        source = f"package.json:scripts.{name}"
        # emo supports both `emo run <script>` and direct script invocation in common workflows.
        found.append(candidate(operation, ["emo", "run", name], source, "medium"))
        found.append(candidate(operation, ["emo", name], source, "medium"))
    if not any(item["operation"] == "bootstrap" for item in found):
        for argv in (["emo", "i"], ["emo", "install"]):
            found.append(candidate("bootstrap", argv, "emo:install", "medium"))
    return found


def node_scripts(package: dict) -> dict[str, str]:
    scripts = package.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    return {key: value for key, value in scripts.items() if isinstance(value, str) and value.strip()}


def documented_commands(content: str) -> Iterator[str]:
    """提取 Markdown 命令片段，忽略注释、否定示例和打印内容。"""
    for line in re.sub(r"<!--.*?-->", "", content, flags=re.S).splitlines():
        if re.search(
                r"禁止|不要|不得|请勿|不应|do not|don't|never|must not|^\s*#|\b(?:echo|printf)\b", line, re.I):
            continue
        yield from re.findall(r"`([^`]+)`", line) or [line]


def _emo_invocations(content: str) -> Iterator[list[str]]:
    for code in documented_commands(content):
        if "emo" not in code:
            continue
        try:
            argv = shlex.split(code.strip().removeprefix("$ "), comments=True)
        except ValueError:
            continue
        if (len(argv) >= 2 and argv[0] == "emo"
                and not any(re.search(r"[;&|$<>`]", arg) or arg in
                            {"-h", "--help", "--version", "--dry-run", "-g", "--global"} for arg in argv)):
            yield argv


def documented_emo(repo: Path, documents: dict[str, str], projects: dict[str, dict]) -> list[dict]:
    """只读解析真实工作区脚本。不要把局部或交互入口加入可执行的默认命令。"""
    declaration = emo_source(repo, projects.get(".", {}))
    if not declaration:
        return []
    results = []
    for doc, content in documents.items():
        for argv in _emo_invocations(content):
            args = argv[1:]
            if args[0] in {"i", "install"}:
                # 不把某个包的部分安装计作整仓初始化。
                if all(opt.startswith("-") and not opt.startswith(("--filter", "-F", "--global", "--dry-run",
                                                                   "--lockfile-only", "--help")) for opt in args[1:]):
                    results.append({**candidate("bootstrap", argv, declaration, "medium"), "documented_in": [doc]})
                continue
            if "--" in args:
                args = args[:args.index("--")]
            if not args:
                continue
            root_only = args[0] == "run-pnpm"
            if root_only:
                args = args[1:]
            selected = None
            args = [token for arg in args
                    for token in (arg.split("=", 1) if arg.startswith("--filter=") else [arg])]
            if "--filter" in args:
                idx = args.index("--filter")
                if idx + 1 >= len(args):
                    continue
                selected = args[idx + 1]
                args = args[:idx] + args[idx + 2:]
            elif not root_only and len(args) == 2 and args[0] in {"build", "start"}:
                selected = args.pop()
            if args[:1] == ["run"]:
                args = args[1:]
            if len(args) != 1 or _unsafe_target(args[0]):
                continue
            name = args[0]
            op = "run" if name in {"start", "dev"} else next(
                (key for key in ("build", "test", "lint", "verify", "bootstrap")
                 if _match_alias(key, {name})), None)
            if not op:
                continue
            for scope, package in projects.items():
                if selected is not None and selected != package.get("name"):
                    continue
                if selected is None and root_only and scope != ".":
                    continue
                scripts = node_scripts(package)
                script = "dev" if argv[1] == "start" and "start" not in scripts else name
                if script not in scripts or re.match(r"^\s*(?:echo\b|printf\b|#|true\b)", scripts[script]):
                    continue
                source = f"{(Path(scope) / 'package.json').as_posix()}:scripts.{script}"
                results.append({**candidate(op, argv, source, "medium"), "documented_in": [doc],
                                "declaration": declaration})
    return results


def _requirement_name(value: Any) -> str | None:
    """从 PEP 508 依赖字符串提取规范化包名；不解析 URL 和版本约束。"""
    if not isinstance(value, str):
        return None
    matched = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", value)
    if not matched:
        return None
    return re.sub(r"[-_.]+", "-", matched.group(1)).lower()


def _python_optional_extras(pyproject: dict[str, Any], tools: tuple[str, ...]) -> list[str]:
    """返回第一个真正提供指定工具的 optional extra。

    同一工具可能被重复声明在 `test` 和 `dev`；只选项目声明顺序中的第一个，
    避免干净 CI 为一条命令安装两组重复依赖。
    """
    project = pyproject.get("project") if isinstance(pyproject.get("project"), dict) else {}
    optional = project.get("optional-dependencies") if isinstance(project.get("optional-dependencies"), dict) else {}
    requested = {re.sub(r"[-_.]+", "-", tool).lower() for tool in tools}
    for extra, requirements in optional.items():
        if not isinstance(extra, str) or not isinstance(requirements, list):
            continue
        packages = {_requirement_name(requirement) for requirement in requirements}
        if any(package and any(package == tool or package.startswith(tool + "-") for tool in requested)
               for package in packages):
            return [extra]
    return []


def _uv_extra_args(extras: list[str] | tuple[str, ...]) -> list[str]:
    return [part for extra in extras for part in ("--extra", extra)]


def python_runner(repo: Path, extras: list[str] | tuple[str, ...] = ()) -> list[str]:
    if (repo / "uv.lock").is_file():
        return ["uv", "run", *_uv_extra_args(extras)]
    if (repo / "poetry.lock").is_file():
        return ["poetry", "run"]
    return []


def detect_python(repo: Path) -> list[dict[str, Any]]:
    pyproject = _load_toml(repo / "pyproject.toml")
    has_python = bool(pyproject) or (repo / "setup.py").is_file() or (repo / "requirements.txt").is_file()
    if not has_python:
        return []
    found: list[dict[str, Any]] = []
    tools = pyproject.get("tool", {}) if isinstance(pyproject.get("tool"), dict) else {}
    required_extras: list[str] = []

    def runner_for(*packages: str) -> list[str]:
        extras = _python_optional_extras(pyproject, packages)
        required_extras.extend(extra for extra in extras if extra not in required_extras)
        return python_runner(repo, extras)

    if (repo / "tox.ini").is_file():
        found.append(candidate("verify", [*runner_for("tox"), "tox"], "tox.ini", "medium"))
    if (repo / "noxfile.py").is_file():
        found.append(candidate("verify", [*runner_for("nox"), "nox"], "noxfile.py", "medium"))
    if "pytest" in tools or (repo / "pytest.ini").is_file() or (repo / "conftest.py").is_file():
        found.append(candidate("test", [*runner_for("pytest"), "pytest"], "pyproject.toml:tool.pytest", "medium"))
    elif (repo / "tests").is_dir():
        found.append(candidate("test", [*python_runner(repo), "python3", "-m", "unittest", "discover", "-s", "tests"], "tests/", "low"))
    if "ruff" in tools:
        found.append(candidate("lint", [*runner_for("ruff"), "ruff", "check", "."], "pyproject.toml:tool.ruff", "medium"))
    elif (repo / ".flake8").is_file() or "flake8" in tools:
        found.append(candidate("lint", [*runner_for("flake8"), "flake8"], "flake8-config", "low"))
    if (repo / "uv.lock").is_file():
        found.append(candidate("bootstrap", ["uv", "sync", *_uv_extra_args(required_extras)], "uv.lock", "medium"))
    elif (repo / "poetry.lock").is_file():
        found.append(candidate("bootstrap", ["poetry", "install"], "poetry.lock", "medium"))
    elif (repo / "requirements.txt").is_file():
        found.append(candidate("bootstrap", ["pip", "install", "-r", "requirements.txt"], "requirements.txt", "low"))
    return found


def _go_candidate(operation: str, argv: list[str], source: str) -> dict[str, Any]:
    directory = Path(source).parent.as_posix()
    if directory != ".":
        argv = ["sh", "-c", f"cd {shlex.quote(directory)} && {shlex.join(argv)}"]
    return candidate(operation, argv, source, "medium")


def _go_operation(argv: list[str]) -> str | None:
    if argv[:2] in (["go", "test"], ["go", "build"], ["go", "vet"]):
        return {"test": "test", "build": "build", "vet": "lint"}[argv[1]]
    return "bootstrap" if argv[:3] == ["go", "mod", "download"] else None


def _static_go_loop(fragment: str, tokens: list[str],
                    modules: dict[str, str]) -> list[dict[str, Any]]:
    """关联固定模块列表的有限循环；只接受受限语法，不执行或展开 shell。"""
    if tokens[:1] == ["for"]:
        argv = ["sh", "-c", fragment]
    elif len(tokens) == 3 and tokens[0] in ("sh", "bash") and tokens[1] == "-c":
        argv = tokens
    else:
        return []
    match = re.fullmatch(
        r'for\s+(?P<var>[A-Za-z_]\w*)\s+in\s+(?P<modules>.+?)(?:;|\n)\s*do\s*'
        r'\(\s*cd\s+(?P<directory>"[^"]+")\s*&&\s*(?P<command>go\s+.+?)'
        r'\s*\)\s*(?:\|\|\s*exit\s+\$\?\s*)?(?:;|\n)\s*done\s*;?', argv[2].strip(),
        re.DOTALL)
    if match is None:
        return []
    variable = match["var"]
    if match["directory"] not in (f'"${variable}"', f'"${{{variable}}}"'):
        return []
    # 参数中的替换、控制符、通配及重定向均不在静态识别范围内。
    if re.search(r"[$`<>|;&()\n{}*?\[\]#\\]", match["modules"] + match["command"]):
        return []
    try:
        directories = shlex.split(match["modules"])
        command = shlex.split(match["command"])
    except ValueError:
        return []
    operation = _go_operation(command)
    if operation is None or not directories:
        return []
    sources = []
    for directory in directories:
        path = Path(directory)
        if (not directory or directory.startswith(("-", "~")) or path.is_absolute() or ".." in path.parts
                or path.as_posix() not in modules):
            return []
        sources.append(modules[path.as_posix()])
    return [candidate(operation, argv, source, "medium") for source in dict.fromkeys(sources)]


def _go_loop_complete(fragment: str) -> bool:
    lexer = shlex.shlex(fragment, posix=True, punctuation_chars=";&|()\n")
    lexer.whitespace, lexer.whitespace_split = " \t\r", True
    depth, start = 0, True
    try:
        for token in lexer:
            if start and token in ("for", "while", "until"):
                depth += 1
            elif start and token == "done":
                depth -= 1
            if start and token in ("do", "then", "else"):
                continue
            start = bool(token) and all(char in ";&|()\n" for char in token)
    except ValueError:
        return False
    return depth == 0 and bool(re.search(r"\bdone\s*;?\s*$", fragment))


def _go_document_fragments(content: str) -> Iterator[tuple[str, str, bool]]:
    """聚合 fenced shell 循环及包装命令，避免把未解析循环内行当根命令。"""
    fence, comment, pending = None, False, []
    pending_bytes = 0
    for line in content.splitlines():
        if "<!--" in line:
            comment = True
        if comment:
            if "-->" in line:
                comment = False
            continue
        stripped = line.strip()
        marker = re.match(r"^(`{3,}|~{3,})", stripped)
        if marker:
            if pending:
                yield "\n".join(pending), "", True
                pending = []
                pending_bytes = 0
            fence = marker[1][0] if fence is None else None
            yield "", "", True
            continue
        if not fence:
            for fragment in re.findall(r"`([^`]+)`", line):
                yield fragment, line, False
            continue
        if pending or re.match(r"^(?:for\b|(?:sh|bash)\s+-c\b)", stripped):
            pending.append(line if pending else stripped)
            pending_bytes += len(line.encode("utf-8")) + 1
            # 超预算后只收集到循环/代码块边界，一次解析并报告未知。
            if pending_bytes > 16384:
                joined = "\n".join(pending) if re.search(r"\bdone\s*;?\s*['\"]?\s*$", stripped) else ""
                if joined and (not joined.startswith("for ") or _go_loop_complete(joined)):
                    yield joined, line, True
                    pending = []
                    pending_bytes = 0
                continue
            joined = "\n".join(pending)
            try:
                tokens = shlex.split(joined, comments=True)
            except ValueError:
                continue
            if joined.startswith("for ") and not _go_loop_complete(joined):
                continue
            if tokens:
                yield joined, line, True
            pending = []
            pending_bytes = 0
        else:
            yield stripped, line, True
    if pending:
        yield "\n".join(pending), "", True


def _go_document_operations(fragment: str) -> set[str]:
    """按命令位置识别 Go 操作；echo、注释和引号正文不构成证据。"""
    try:
        lexer = shlex.shlex(fragment, posix=True, punctuation_chars=";&|()\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return set()
    if len(tokens) == 3 and tokens[:2] in (["sh", "-c"], ["bash", "-c"]):
        return _go_document_operations(tokens[2])
    found = set()
    start = True
    for index, token in enumerate(tokens):
        if start and token == "go":
            operation = _go_operation(tokens[index:index + 3])
            if operation:
                found.add(operation)
        if start and token in ("do", "then", "else"):
            start = True
        elif token and all(char in ";&|()\n" for char in token):
            start = True
        else:
            start = False
    return found


def _go_loop_issue(fragment: str, modules: dict[str, str]) -> str | None:
    """只将动态范围或超预算标为 unknown，明确无效入口仍然失败。"""
    operations = _go_document_operations(fragment)
    if not operations:
        return None
    try:
        tokens = shlex.split(fragment, comments=True)
    except ValueError:
        return "unparsed shell quoting"
    body = tokens[2] if len(tokens) == 3 and tokens[:2] in (["sh", "-c"], ["bash", "-c"]) else fragment
    # 明确吞错或附加副作用不属于“尚未解析”的有效候选。
    if any(not re.match(r"exit\s+\$\?(?:\s|;|$)", body[match.end():])
           for match in re.finditer(r"\|\|\s*", body)):
        return None
    if len(body.encode("utf-8")) > 16384 or len(shlex.split(body, comments=True)) > 512:
        return "loop byte or token limit"
    header = re.match(r"for\s+\w+\s+in\s+(.+?)(?:;|\n)\s*do\b", body, re.DOTALL)
    if header:
        try:
            directories = shlex.split(header[1])
        except ValueError:
            return "unparsed module list"
        if len(directories) > 64:
            return "loop module limit"
        if re.search(r"[$`*?\[\]]", header[1]):
            return "dynamic module list"
        if any(Path(d).is_absolute() or ".." in Path(d).parts or
               d.startswith(("-", "~")) or Path(d).as_posix() not in modules for d in directories):
            return None
        variable = re.match(r"for\s+([A-Za-z_]\w*)", body)[1]
        directory = re.search(r"\bcd\s+([^&;\n]+?)\s*&&", body)
        if directory and directory[1] not in (f'"${variable}"', f'"${{{variable}}}"'):
            return None
    if re.search(r"\bgo\s+(?:test|vet|build|mod\s+download)\s+[^;\n)]*[$`]", body):
        return "dynamic Go arguments"
    if re.search(r"\bcd\s+[\"']?\$[^;\n)]*", body) and not header:
        return "dynamic working directory"
    if header and (re.search(r"\b(?:if|while|case|until)\b", body) or
                   not re.search(r"\(\s*cd\b", body)):
        return "unsupported loop control"
    return None


def _documented_go_candidates(repo: Path, sources: list[str],
                              issues: list[dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """解析直接 Go、简单 cd 和固定模块循环，保留真实参数及执行目录。"""
    modules = {Path(source).parent.as_posix(): source for source in sources}
    found = []
    issues = issues if issues is not None else []
    for name in ("AGENTS.md", "README.md"):
        safe = local_file(repo, name)
        if safe is None:
            continue
        try:
            with safe.open("rb") as stream:
                raw = stream.read(262145)
            if len(raw) > 262144:
                raise ValueError("documentation byte limit")
            content = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError, ValueError) as error:
            for operation in ("bootstrap", "build", "lint", "test"):
                issues.append({"operation": operation, "source": name,
                               "reason": "documentation byte limit" if isinstance(error, ValueError)
                               and not isinstance(error, UnicodeDecodeError) else "documentation read failure"})
            continue
        directory = "."
        dynamic_directory = False
        for fragment, line, fenced in _go_document_fragments(content):
            if not fragment:
                directory = "."
                dynamic_directory = False
                continue
            fragments = [fragment]
            generic_module = bool(re.search(r"(?:受影响|对应|各个|各)模块目录", line))
            for fragment in fragments:
                if fragment.startswith("#"):
                    continue
                try:
                    lexer = shlex.shlex(fragment, posix=True, punctuation_chars=";&|")
                    lexer.whitespace_split = True
                    lexer.commenters = "#"
                    tokens = list(lexer)
                except ValueError:
                    continue
                if tokens[:1] == ["for"] or tokens[:2] in (["sh", "-c"], ["bash", "-c"]):
                    reason = _go_loop_issue(fragment, modules)
                    if reason:
                        for operation in sorted(_go_document_operations(fragment)):
                            issues.append({"operation": operation, "source": name, "reason": reason})
                        continue
                    if directory == ".":
                        for item in _static_go_loop(fragment, tokens, modules):
                            item["documented_in"] = [name]
                            found.append(item)
                    continue
                segments: list[list[str]] = [[]]
                for token in tokens:
                    if token in ("&&", ";"):
                        segments.append([])
                    else:
                        segments[-1].append(token)
                for tokens in segments:
                    if not tokens:
                        continue
                    if any(re.search(r"\$[\w{(]|[`<>|;&\n]", token) for token in tokens):
                        if tokens[0] == "cd":
                            directory = ""
                            dynamic_directory = bool(re.search(r"[$`]", " ".join(tokens)))
                        operation = _go_operation(tokens)
                        if operation and "||" not in tokens and re.search(r"[$`]", " ".join(tokens)):
                            issues.append({"operation": operation, "source": name, "reason": "dynamic Go arguments"})
                        continue
                    if len(tokens) == 2 and tokens[0] == "cd":
                        path = Path(directory) / tokens[1]
                        if path.is_absolute() or ".." in path.parts:
                            directory = ""
                        else:
                            directory = path.as_posix()
                        dynamic_directory = False
                        continue
                    operation = _go_operation(tokens)
                    if operation is None:
                        continue
                    if dynamic_directory:
                        issues.append({"operation": operation, "source": name, "reason": "dynamic working directory"})
                        continue
                    directories = [directory]
                    if generic_module:
                        directories = [module for module in modules if module != "."]
                    elif not fenced:
                        explicit = [
                            module for module in modules if module != "." and re.search(
                                rf"(?<![\w/]){re.escape(module)}/?\s*(?:模块)?\s*目录", line
                            )
                        ]
                        if explicit:
                            directories = explicit
                    for module in directories:
                        if module not in modules:
                            continue
                        item = _go_candidate(operation, tokens, modules[module])
                        item["documented_in"] = [name]
                        found.append(item)
    return found


def detect_go(repo: Path, documentation_issues: list[dict[str, str]] | None = None) -> list[dict[str, Any]]:
    # 命令配置发现保持纯文件读取，不为模块枚举启动 Git 子进程。
    sources = []
    inspected = 0
    for root, directories, files in os.walk(repo):
        base = Path(root)
        directories[:] = sorted(
            (name for name in directories
             if name not in IGNORED_DIRS
             and not (base / name).is_symlink()
             and not (base / name / ".git").exists()),
            # 在有界遍历中先读取模块，避免本地大缓存抢占全部发现预算。
            key=lambda name: (not (base / name / "go.mod").is_file(), name),
        )
        relative = (base / "go.mod").relative_to(repo).as_posix()
        if "go.mod" in files and local_file(repo, relative):
            sources.append(relative)
        inspected += len(files)
        if inspected >= 20000:
            break
    # 根目录约定优先；声明了参数的文档入口优先于生态默认命令。
    sources.sort(key=lambda source: (source != "go.mod", source))
    found = _documented_go_candidates(repo, sources, documentation_issues)
    for source in sources:
        found.extend([
            _go_candidate("build", ["go", "build", "./..."], source),
            _go_candidate("test", ["go", "test", "./..."], source),
            _go_candidate("bootstrap", ["go", "mod", "download"], source),
        ])
    if not sources:
        return []
    if (repo / ".golangci.yml").is_file() or (repo / ".golangci.yaml").is_file():
        found.append(candidate("lint", ["golangci-lint", "run"], ".golangci.yml", "medium"))
    else:
        for source in sources:
            item = _go_candidate("lint", ["go", "vet", "./..."], source)
            item["confidence"] = "low"
            found.append(item)
    return sorted(found, key=lambda item: item["source"] != "go.mod")


def detect_rust(repo: Path) -> list[dict[str, Any]]:
    if not (repo / "Cargo.toml").is_file():
        return []
    return [
        candidate("build", ["cargo", "build"], "Cargo.toml", "medium"),
        candidate("test", ["cargo", "test"], "Cargo.toml", "medium"),
        candidate("lint", ["cargo", "clippy", "--", "-D", "warnings"], "Cargo.toml", "medium"),
        candidate("bootstrap", ["cargo", "fetch"], "Cargo.toml", "medium"),
        candidate("security-check", ["cargo", "audit"], "Cargo.toml", "low"),
    ]


def detect_jvm(repo: Path) -> list[dict[str, Any]]:
    if (repo / "pom.xml").is_file():
        runner = ["./mvnw"] if (repo / "mvnw").is_file() else ["mvn"]
        return [
            candidate("build", [*runner, "-B", "package", "-DskipTests"], "pom.xml", "medium"),
            candidate("test", [*runner, "-B", "test"], "pom.xml", "medium"),
            candidate("verify", [*runner, "-B", "verify"], "pom.xml", "medium"),
        ]
    gradle = next((name for name in ("build.gradle", "build.gradle.kts") if (repo / name).is_file()), None)
    if gradle:
        runner = ["./gradlew"] if (repo / "gradlew").is_file() else ["gradle"]
        return [
            candidate("build", [*runner, "build", "-x", "test"], gradle, "medium"),
            candidate("test", [*runner, "test"], gradle, "medium"),
            candidate("verify", [*runner, "check"], gradle, "medium"),
        ]
    return []


PROVIDERS: tuple[Callable[[Path], list[dict[str, Any]]], ...] = (
    detect_make,
    detect_shell,
    detect_mise,
    detect_just,
    detect_task,
    detect_node,
    detect_emo,
    detect_python,
    detect_go,
    detect_rust,
    detect_jvm,
)


def detect_candidates(repo: Path) -> list[dict[str, Any]]:
    """返回全部候选，供审计展示；不做去重。"""
    found: list[dict[str, Any]] = []
    for provider in PROVIDERS:
        found.extend(provider(repo))
    return found


def documentation_candidates(repo: Path) -> list[dict[str, Any]]:
    """只为文档取证扩展 pnpm 调用形式，保持默认执行命令及其优先级。"""
    candidates = detect_candidates(repo)
    if not local_file(repo, "pnpm-lock.yaml") or not local_file(repo, "package.json"):
        return candidates
    scripts = node_scripts(_load_json(repo / "package.json"))
    # 与标准操作别名重叠的 pnpm 内置命令。pnpm test 本身就调用 scripts.test。
    reserved = {"audit", "ci", "init", "install", "install-test", "setup"}
    result = []
    for item in candidates:
        argv = item["argv"]
        if argv[:2] != ["pnpm", "run"]:
            result.append(item)
            continue
        name = argv[2]
        body = scripts.get(name, "")
        if not body or re.match(r"^\s*(?:echo\b|printf\b|#|true\b)", body):
            continue
        result.append(item)
        if name not in reserved:
            result.append({**item, "argv": ["pnpm", name]})
    return result


def detect_commands(repo: Path) -> dict[str, dict[str, Any]]:
    """每个标准操作选出置信度最高的一条；无候选时保留空 argv 并标记 unresolved。"""
    best: dict[str, dict[str, Any]] = {}
    for item in detect_candidates(repo):
        operation = item["operation"]
        if operation == "build" and item["argv"][:1] == ["make"] and _unsafe_target(item["argv"][-1]):
            continue
        current = best.get(operation)
        if current is None or CONFIDENCE_RANK[item["confidence"]] > CONFIDENCE_RANK[current["confidence"]]:
            best[operation] = item
    result: dict[str, dict[str, Any]] = {}
    for operation in STANDARD_COMMANDS:
        item = best.get(operation)
        result[operation] = {
            "argv": item["argv"] if item else [],
            "required": operation == "verify",
            "source": item["source"] if item else "unresolved",
        }
    # verify 没有专用入口时，回落到 lint+test 里可用的那个，并如实记录回落来源。
    if not result["verify"]["argv"]:
        # verify 是正确性门槛，优先回落到 test 而不是 lint。
        fallback = next((result[name] for name in ("test", "lint") if result[name]["argv"]), None)
        if fallback:
            result["verify"] = {"argv": list(fallback["argv"]), "required": True, "source": f"fallback:{fallback['source']}"}
    return result


# --- 仓库事实探测（来自 amon 真实接入的反馈） ------------------------------

CI_CONFIG_LOCATIONS = (
    ".github/workflows", ".codebase/pipelines", ".gitlab/ci", ".circleci",
)
CI_CONFIG_FILES = (
    ".gitlab-ci.yml", ".gitlab-ci.yaml", "Jenkinsfile", "azure-pipelines.yml",
    ".circleci/config.yml", "bitbucket-pipelines.yml", ".drone.yml", "cloudbuild.yaml",
)
CONTRACT_PATTERNS = (
    ("proto/**/*.proto", "protobuf"), ("**/*.proto", "protobuf"),
    ("api/**/*.yaml", "openapi"), ("openapi/**/*.yaml", "openapi"),
    ("**/openapi.yaml", "openapi"), ("**/openapi.json", "openapi"),
    ("**/swagger.yaml", "openapi"), ("schemas/*.json", "json-schema"),
    ("**/*.graphql", "graphql"), ("**/*.avsc", "avro"), ("**/*.thrift", "thrift"),
)
GENERATED_NAME_PATTERNS = (
    "*.pb.go", "*.pb.gw.go", "*.validate.go", "*_generated.go", "*.gen.go",
    "*.swagger.json", "*_pb2.py", "*_pb2_grpc.py", "*.g.dart", "*.generated.ts",
)
GENERATED_CONTENT_MARKERS = ("Code generated by", "DO NOT EDIT", "@generated", "AUTOGENERATED", "autogenerated")
SIDE_EFFECT_MARKERS = (
    ("rm -rf", "会删除文件"), ("rm -f", "会删除文件"),
    ("gofmt -w", "会改写源码"), ("goimports -w", "会改写源码"),
    ("--write", "会改写源码"), ("--fix", "会改写源码"), ("-i ", "可能原地改写"),
)
SCRIPT_DIR_CANDIDATES = ("scripts", "script", "bin", "hack", "tools", "tool")


#: CI 配置由哪个托管平台执行（按路径前缀）。Jenkins、CircleCI 这类外部 CI 可以接任何平台，
#: 不在表里，归为“可能执行”，不因托管平台不同而排除。
CI_EXECUTORS = (
    (".github/workflows/", "github"), (".codebase/pipelines/", "codebase"), (".gitlab/ci/", "gitlab"),
    (".gitlab-ci.yml", "gitlab"), (".gitlab-ci.yaml", "gitlab"),
)
#: 托管平台 -> 它会执行的 CI 落点，用于失败提示。
PLATFORM_CI_LOCATIONS = {
    "github": ".github/workflows/*.yml", "gitlab": ".gitlab-ci.yml", "codebase": ".codebase/pipelines/*.yaml",
}


def ci_executor(relative: str) -> str | None:
    """返回执行该 CI 配置的托管平台；外部 CI 返回 None。"""
    return next((platform for prefix, platform in CI_EXECUTORS if relative.startswith(prefix)), None)


def ci_location(relative: str) -> str:
    """CI 配置所在的平台落点（目录或根文件），用于观察信息。"""
    prefix = next((prefix for prefix, _ in CI_EXECUTORS if relative.startswith(prefix)), relative)
    return prefix.rstrip("/")


def classify_ci_files(repo: Path) -> dict[str, Any]:
    """把 CI 配置按“托管平台会不会执行”分成两组。

    托管平台只从 origin 的主机名判断；判断不出（没有 remote、未知主机）时不做过滤，
    全部算作执行，保持原有行为。外部 CI 一律算作执行。
    """
    files = detect_all_ci_files(repo)
    platform = detect_hosting_platform(repo) if files else "unknown"
    if platform == "unknown":
        return {"platform": platform, "files": files, "executed": files, "ignored": []}
    executed = [name for name in files if ci_executor(name) in (None, platform)]
    return {"platform": platform, "files": files, "executed": executed,
            "ignored": [name for name in files if name not in executed]}


def detect_ci_files(repo: Path) -> list[str]:
    """托管平台会执行的 CI 配置；平台未知时就是全部 CI 配置。

    CI 检查、入口引用和 Manifest 的 CI 证据都只认这一组：不会执行的配置不是门禁。
    """
    return classify_ci_files(repo)["executed"]


def codebase_template_contracts() -> dict[str, Any]:
    """读取随工具发布的模板能力声明。"""
    import yaml

    contracts_path = Path(__file__).resolve().parents[1] / "references" / "codebase-ci-templates.yaml"
    try:
        contracts = yaml.safe_load(_read(contracts_path)) or {}
    except Exception:
        contracts = {}
    templates = contracts.get("templates", {}) if isinstance(contracts, dict) else {}
    return {key: value for key, value in templates.items() if isinstance(value, dict)} if isinstance(templates, dict) else {}


def detect_codebase_template_contracts(repo: Path) -> list[dict[str, Any]]:
    """Return known capabilities of executed Codebase pipeline templates."""
    import yaml

    templates = codebase_template_contracts()
    found: list[dict[str, Any]] = []
    for relative in detect_ci_files(repo):
        if not relative.startswith(".codebase/pipelines/"):
            continue
        try:
            document = yaml.safe_load(_read(repo / relative)) or {}
        except Exception:
            continue
        if not isinstance(document, dict):
            continue
        template = document.get("template")
        contract = templates.get(template) if isinstance(template, str) else None
        if isinstance(contract, dict):
            found.append({"path": relative, "template": template, **contract})
    return found


def detect_all_ci_files(repo: Path) -> list[str]:
    """识别仓库里全部 CI 配置（不论托管平台是否执行），含内部 Codebase 流水线目录。"""
    found: list[Path] = []
    for directory in CI_CONFIG_LOCATIONS:
        path = repo / directory
        if path.is_dir():
            found.extend(sorted(p for p in path.glob("*.y*ml") if p.is_file()))
    for name in CI_CONFIG_FILES:
        if (repo / name).is_file():
            found.append(repo / name)
    return sorted({str(path.relative_to(repo)) for path in found})


#: 流水线里承载门禁语义的顶层键。AGENTS.md 只点出键名，数值以流水线为准，避免抄写漂移。
CI_GATE_KEYS = ("coverage_config", "check_deadcode")


def detect_ci_gates(repo: Path, relative: str) -> list[str]:
    """返回门禁键；读取或解析失败由调用方报告为 unknown。"""
    import yaml
    document = yaml.safe_load((repo / relative).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("CI 配置根节点不是映射")
    return [key for key in CI_GATE_KEYS if key in document]


#: 依赖、构建与缓存目录：里面是第三方或生成的内容，不是本仓库的事实。
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "vendor", "target", "dist", "build", "__pycache__",
                ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".cache", ".gradle", ".next", ".idea",
                ".codegraph", "site-packages"}


#: 运行期文件清单缓存：(仓库绝对路径, limit) -> 文件列表。只在 repo_files_cache() 范围内存在。
#: 一次 fix 里各 detector 与派生文档会调用 repo_files 几十次，每次起一个 git 子进程；
#: 文件集合只会被本工具的写入（fixers.apply）或执行仓库命令改变，这两处都会调用
#: invalidate_repo_files()。范围外不缓存：测试与长驻调用方在两次调用之间改仓库不会读到旧清单。
_FILES_CACHE: dict[tuple[str, int | None], list[str]] | None = None


@contextlib.contextmanager
def repo_files_cache() -> Iterator[None]:
    """在一次 scan/fix 运行内复用 repo_files 的结果；可嵌套，只有最外层负责清理。"""
    global _FILES_CACHE
    outermost = _FILES_CACHE is None
    if outermost:
        _FILES_CACHE = {}
    try:
        yield
    finally:
        if outermost:
            _FILES_CACHE = None


def invalidate_repo_files() -> None:
    """仓库内容可能变了（写入文件、改 .gitignore、执行仓库命令）：丢弃缓存的文件清单。"""
    if _FILES_CACHE is not None:
        _FILES_CACHE.clear()


def repo_files(repo: Path, limit: int | None = 20000) -> list[str]:
    """仓库自身的文件：Git 仓库取已跟踪与未忽略的新文件，否则遍历并跳过依赖和缓存目录。

    探测仓库事实只看这里。直接 rglob 会钻进 .venv、node_modules，既慢又把第三方文件当成本仓库事实。
    ``limit=None`` 用于必须基于完整文件集作结论的检查；其他探测默认保留上限，避免大仓扫描失控。
    """
    if _FILES_CACHE is None:
        return _list_repo_files(repo, limit)
    key = (str(Path(repo).resolve()), limit)
    if key not in _FILES_CACHE:
        _FILES_CACHE[key] = _list_repo_files(repo, limit)
    return list(_FILES_CACHE[key])                     # 返回副本：调用方改列表不能污染缓存


def _list_repo_files(repo: Path, limit: int | None) -> list[str]:
    try:
        result = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                capture_output=True, text=True, timeout=20, check=False)
        if result.returncode == 0:
            found = sorted({name for name in result.stdout.split("\0") if name})
            return found if limit is None else found[:limit]
    except (OSError, subprocess.TimeoutExpired):
        pass
    found: list[str] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        base = Path(root).relative_to(repo)
        found.extend((base / name).as_posix() for name in sorted(files))
        if limit is not None and len(found) >= limit:
            break
    return found if limit is None else found[:limit]


def _own(relative: str) -> bool:
    return not set(Path(relative).parts[:-1]) & (IGNORED_DIRS | WALK_SKIP_DIRS)


def glob_regex(pattern: str) -> "re.Pattern[str]":
    """与 Path.glob 一致的相对路径匹配：`**` 匹配零到多级目录，`*` 不跨目录。"""
    parts = pattern.split("/")
    regex = ""
    for index, part in enumerate(parts):
        if part == "**":
            regex += "(?:[^/]+/)*"
            continue
        regex += "".join("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char) for char in part)
        regex += "/" if index < len(parts) - 1 else ""
    return re.compile(regex + r"\Z")


def detect_contracts(repo: Path) -> list[str]:
    """映射已有接口契约，不搬迁也不复制。"""
    found: list[str] = []
    files = [name for name in repo_files(repo) if _own(name)]
    for pattern, _kind in CONTRACT_PATTERNS:
        matcher = glob_regex(pattern)
        if any(matcher.match(name) for name in files):
            found.append(pattern)
        if len(found) >= 3:
            break
    # 同族的宽泛模式已被更具体的覆盖时去掉，避免重复匹配。
    if "proto/**/*.proto" in found and "**/*.proto" in found:
        found.remove("**/*.proto")
    return found


def detect_generated(repo: Path) -> list[str]:
    """识别不可手工编辑的生成物，供 AGENTS.md 明确列出。"""
    names = {Path(name).name for name in repo_files(repo) if _own(name)}
    return [pattern for pattern in GENERATED_NAME_PATTERNS if any(fnmatch.fnmatch(name, pattern) for name in names)]


#: 迁移脚本所在目录名。appo 这类仓库按版本放在 etc/upgrade/<version>/*.sql。
MIGRATION_DIR_NAMES = {"migrations", "migration", "migrate", "upgrade", "flyway", "versions"}
MIGRATION_SUFFIXES = (".sql",)
WALK_SKIP_DIRS = {"node_modules", "vendor", "target", "dist", "build", "__pycache__"}


def detect_migrations(repo: Path, limit: int = 3) -> list[str]:
    """识别已发布迁移脚本的目录，返回 `<dir>/**`；隐藏目录和依赖目录不扫。"""
    found: list[str] = []
    for name in repo_files(repo):
        parts = Path(name).parts[:-1]
        if not name.endswith(MIGRATION_SUFFIXES) or not _own(name) or any(part.startswith(".") for part in parts):
            continue
        hit = next((index for index, part in enumerate(parts) if part in MIGRATION_DIR_NAMES), None)
        if hit is None:
            continue
        pattern = "/".join(parts[:hit + 1]) + "/**"
        if pattern not in found:
            found.append(pattern)
            if len(found) >= limit:
                break
    return found


def detect_submodules(repo: Path) -> list[str]:
    """从 .gitmodules 读取子模块路径；只读文件，不调用 git。"""
    return [path.strip().strip('"') for path in re.findall(
        r"^\s*path\s*=\s*(.+?)\s*$", _read(repo / ".gitmodules"), re.MULTILINE)]


def uninitialized_submodules(repo: Path) -> list[str]:
    """子模块目录不存在或为空，说明还没有执行 `git submodule update --init`。"""
    return [path for path in detect_submodules(repo)
            if not (repo / path).is_dir() or not any((repo / path).iterdir())]


def detect_script_dir(repo: Path) -> str:
    """复用仓库已有的脚本目录，不新建第二个。"""
    for name in SCRIPT_DIR_CANDIDATES:
        if (repo / name).is_dir():
            return name
    return "scripts"


def detect_side_effects(repo: Path) -> list[dict[str, str]]:
    """找出会改写或删除工作区的 make 目标，避免被当成只读验证入口。"""
    makefile = next((repo / name for name in ("Makefile", "makefile", "GNUmakefile") if (repo / name).is_file()), None)
    if makefile is None:
        return []
    found: dict[str, str] = {}
    prerequisites: dict[str, list[str]] = {}
    target = None
    for line in _read(makefile).splitlines():
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*:(?![=])(.*)$", line)
        if match:
            target = match.group(1)
            prerequisites[target] = match.group(2).split()
            continue
        if target and line.startswith("\t"):
            for marker, reason in SIDE_EFFECT_MARKERS:
                if marker in line:
                    found.setdefault(target, reason)
                    break
    # 依赖了副作用目标的目标同样有副作用，例如 check: fmt vet lint。
    for _ in range(len(prerequisites)):
        for name, deps in prerequisites.items():
            if name in found:
                continue
            inherited = next((dep for dep in deps if dep in found), None)
            if inherited:
                found[name] = f"依赖 {inherited}，{found[inherited]}"
    # .PHONY / .DEFAULT 等特殊目标不是可执行入口。
    return [{"target": name, "reason": reason} for name, reason in sorted(found.items()) if not name.startswith(".")]


def detect_toolchain(repo: Path) -> dict[str, str]:
    """提取语言运行时基线，让 Agent 知道版本不匹配的失败不是业务失败。"""
    result: dict[str, str] = {}
    go_mod = _read(repo / "go.mod")
    match = re.search(r"^go\s+(\d+\.\d+(?:\.\d+)?)", go_mod, re.MULTILINE)
    if match:
        result["go"] = match.group(1)
    for name, key in ((".python-version", "python"), (".nvmrc", "node"), (".node-version", "node"),
                      (".ruby-version", "ruby"), ("rust-toolchain", "rust")):
        value = _read(repo / name).strip()
        if value:
            result[key] = value.splitlines()[0].strip()
    engines = _load_json(repo / "package.json").get("engines")
    if isinstance(engines, dict):
        for key, value in engines.items():
            result.setdefault(key, str(value))
    return result


# --- 既有工程对象目录探测 ---------------------------------------------------

#: 对象类别 -> (候选目录, 文件 glob)。按优先级排列，命中即停。
#: Requirement 和 Policy 以人手写的散文为主，优先认 markdown；
#: 老仓库里的 YAML 形式仍然能被识别，不强制迁移。
OBJECT_ROOT_CANDIDATES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "requirements": (("docs/workitems/active", "docs/requirements", "engineering/requirements", "specs/requirements",
                      "spec/requirements", "requirements", "docs/specs"), ("REQ-*.md", "*.y*ml")),
    "deliveries": (("engineering/deliveries", "specs/deliveries", "spec/deliveries", "deliveries"), ("*.y*ml",)),
    "evidence": (("engineering/evidence", "specs/evidence", "spec/evidence", "evidence"), ("*.y*ml",)),
    "policies": (("docs/rules", "docs/policies", "engineering/policies", "policies", "policy"),
                 ("POL-*.md", "*.y*ml")),
    "waivers": (("engineering/waivers", "policies/waivers", "waivers"), ("*.y*ml",)),
    "adrs": (("docs/architecture", "docs/decisions", "engineering/decisions", "docs/adr", "architecture/decisions",
              "doc/adr", "adr", "decisions"), ("ADR-*.md",)),
}

# --- 代码托管平台（forge）-----------------------------------------------------

FORGES = ("gitlab", "github", "codebase")

#: forge -> (CI 配置路径, MR/PR 模板路径, Manifest 里的 evidence 类型)
#: Codebase 的 MR 模板沿用 GitLab 落点：已接入仓库（如 appo）就放在那里，改落点会生成第二份模板。
FORGE_LAYOUT = {
    "gitlab": (".gitlab-ci.yml",
               ".gitlab/merge_request_templates/Engineering-Contract.md", "gitlab-ci"),
    "github": (".github/workflows/verify.yml",
               ".github/pull_request_template.md", "github-actions"),
    "codebase": (".codebase/pipelines/ut.yaml",
                 ".gitlab/merge_request_templates/Engineering-Contract.md", "codebase-ci"),
}

#: 内部 Codebase 的托管域名；remote 命中即按 codebase 落点。
CODEBASE_HOSTS = ("code.byted.org",)

#: 推断不出来时按这个生成。检查器本身对两个平台一视同仁，这只影响新建文件放哪儿。
DEFAULT_FORGE = "gitlab"


def mr_templates(repo: Path) -> list[str]:
    """发现可复用的 MR 模板。人工路由只用于读取，不作为新文件写入路径。"""
    from shared_knowledge import markdown_blocks

    candidates = []
    entry = local_file(repo, "AGENTS.md")
    if entry:
        candidates.extend(re.findall(
            r"(?i)\[(?:MR|PR|合并请求)\s*模板\]\(([\w./-]+\.md)\)",
            markdown_blocks(_read(entry)),
        ))
    # 按磁盘上的实际大小写读取，避免在大小写不敏感的文件系统上重复计数。
    github = local_file(repo, ".github", allow_directory=True)
    if github and github.is_dir():
        candidates.extend(f".github/{path.name}" for path in github.iterdir()
                          if path.name.lower() == "pull_request_template.md")
    candidates.extend([
        ".codebase/pull_request_template.md", "docs/merge_request_template.md",
        "docs/pull-request-template.md", "PULL_REQUEST_TEMPLATE.md",
    ])
    for folder in (".gitlab/merge_request_templates", ".github/PULL_REQUEST_TEMPLATE"):
        directory = local_file(repo, folder, allow_directory=True)
        if directory and directory.is_dir():
            candidates.extend(str(path.relative_to(repo.resolve())) for path in sorted(directory.glob("*.md")))
    return sorted({str(Path(name)) for name in candidates
                   if not Path(name).is_absolute() and local_file(repo, name) is not None})


def mr_guidance(repo: Path) -> str:
    templates = mr_templates(repo)
    if len(templates) == 1 and re.fullmatch(r"[\w./-]+", templates[0]):
        action = f"先读 [MR 模板]({templates[0]})"
    elif len(templates) > 1:
        action = "按变更类型选择已有 MR 模板"
    elif templates:
        action = "优先复用仓库已有的 MR 模板"
    else:
        default = FORGE_LAYOUT[detect_forge(repo)][1]
        action = f"如有 MR 模板，优先复用（默认位置 `{default}`）"
    return action + "，简述原因、行为变化、影响范围和验证结果，按需裁剪。"


def detect_forge(repo: Path) -> str:
    """判断这个仓库属于哪个代码托管平台。

    先看仓库里已有的事实，再看 origin 的域名——已经存在的配置比 remote 更可信，
    因为 remote 可能还没配，或者临时指向了镜像。`.codebase/` 最先看：
    Codebase 仓库常同时带 `.gitlab/` 模板目录，但流水线只认 `.codebase/pipelines/`。

    例外：origin 在内部 Codebase 时以 remote 为准。Codebase 只执行 `.codebase/pipelines/`，
    仓库里遗留的 `.github/workflows/` 或 `.gitlab-ci.yml` 不会运行，新建落点必须跟托管平台走。
    公网 GitHub/GitLab 常互为镜像，仍按仓库既有配置判断。
    """
    if detect_hosting_platform(repo) == "codebase":
        return "codebase"
    if (repo / ".codebase").is_dir():
        return "codebase"
    if (repo / ".gitlab-ci.yml").is_file() or (repo / ".gitlab-ci.yaml").is_file():
        return "gitlab"
    if any(name.startswith(".github/workflows/") for name in detect_all_ci_files(repo)):
        return "github"
    remote = _git_remote(repo).lower()
    if any(host in remote for host in CODEBASE_HOSTS):
        return "codebase"
    if "gitlab" in remote:
        return "gitlab"
    if "github" in remote:
        return "github"
    if (repo / ".github").is_dir():
        return "github"
    if (repo / ".gitlab").is_dir():
        return "gitlab"
    return DEFAULT_FORGE


def detect_hosting_platform(repo: Path) -> str:
    """只按 origin 判断托管平台：codebase、github、gitlab，判断不出为 unknown。

    与“仓库里有哪些 CI 配置”分开：配置存在不代表托管平台会执行它。
    """
    return hosting_platform_of(_git_remote(repo))


def hosting_platform_of(url: str) -> str:
    host = _remote_host(url)
    if not host:
        return "unknown"
    if any(host == name or host.endswith("." + name) for name in CODEBASE_HOSTS):
        return "codebase"
    return next((name for name in ("github", "gitlab") if name in host), "unknown")


def _remote_host(url: str) -> str:
    """从 remote URL 取主机名；本地路径和 file:// 没有主机，返回空串。"""
    url = url.strip()
    match = (re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?([^/:]+)", url, re.I)
             or re.match(r"^(?:[^@/:]+@)?([^/:]+):(?!/)", url))
    return match.group(1).lower() if match else ""


#: (仓库路径, Git 配置文件签名) -> origin URL。一次扫描里每行 AGENTS.md 都会问一次 CI 配置，
#: 不缓存就要为每行起一个 git 子进程；配置文件一改签名就变，缓存随之失效。
_REMOTE_CACHE: dict[tuple[str, Any], str] = {}


def _git_remote(repo: Path) -> str:
    marker = repo / ".git"
    try:
        stat = (marker / "config" if marker.is_dir() else marker).stat()
        signature: Any = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
    except OSError:
        signature = None
    key = (str(repo.resolve()), signature)
    if key not in _REMOTE_CACHE:
        try:
            # `git remote get-url` 会应用调用环境的 url.*.insteadOf。Codebase CI 为拉取代码
            # 注入的全局 rewrite 会把仓库原本的 code.byted.org 改写成 git.byted.org，进而
            # 把托管平台误判为 GitLab。平台事实必须取仓库自身写入的原始 origin 配置。
            result = subprocess.run(["git", "-C", str(repo), "config", "--local", "--get",
                                     "remote.origin.url"],
                                    capture_output=True, text=True, timeout=5, check=False)
            _REMOTE_CACHE[key] = result.stdout.strip() if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""
    return _REMOTE_CACHE[key]


#: 仓库没有既有对象目录时的默认落点。`init` 和 `fix` 共用这一份，
#: 否则两条生成路径会给出不同布局，同一个 Kit 产出的仓库彼此对不上。
#: 人手写的三类是 markdown，按 ECS 文档布局放入 workitems、rules 和 architecture；
#: 工具维护的 Delivery 和 Evidence 保持 YAML，放 `specs/`；
#: Waiver 是 Policy 的例外，跟 Policy 的执行面走 `policies/waivers/`。
DEFAULT_OBJECT_SOURCES: dict[str, str] = {
    "requirements": "docs/workitems/active/REQ-*.md",
    "policies": "docs/rules/POL-*.md",
    "adrs": "docs/architecture/ADR-*.md",
    "deliveries": "specs/deliveries/*.yaml",
    "evidence": "specs/evidence/*.yaml",
    "waivers": "policies/waivers/*.yaml",
}


def onboarding_mode(repo: Path, manifest: dict | None) -> str:
    """仅新接入默认即时验证，已有清单或历史索引沿用原有约束。"""
    if manifest is not None:
        repository = manifest.get("repository")
        return repository.get("verification_mode", "recorded") if isinstance(repository, dict) else "recorded"
    return "recorded" if "evidence" in detect_object_roots(repo) else "live"


def resolve_object_sources(repo: Path) -> dict[str, str]:
    """既有对象目录优先映射，其余落到默认布局。"""
    existing = detect_object_roots(repo)
    return {kind: existing.get(kind, default) for kind, default in DEFAULT_OBJECT_SOURCES.items()}


def object_directory(pattern: str) -> str:
    """从 sources glob 反推目录，用于派生文档里的位置说明。

    通配符前面可能还带文件名前缀（`docs/architecture/ADR-*.md`），
    截到最后一个 `/` 才是目录，否则会得到 `docs/architecture/ADR-` 这种半截路径。
    """
    head = pattern.split("*", 1)[0]
    return (head.rsplit("/", 1)[0] if "/" in head else "") or "."


def detect_object_roots(repo: Path) -> dict[str, str]:
    """找出仓库里已经在用的工程对象目录。

    只有目录存在**且已经有匹配文件**才算既有约定；空目录不算，
    否则会把一个偶然同名的空目录当成事实来源。
    """
    found: dict[str, str] = {}
    for kind, (candidates, globs) in OBJECT_ROOT_CANDIDATES.items():
        matched = False
        for relative in candidates:
            directory = repo / relative
            if not directory.is_dir():
                continue
            for file_glob in globs:
                if next((path for path in directory.glob(file_glob) if path.is_file()), None) is None:
                    continue
                found[kind] = f"{relative}/{file_glob.replace('*.y*ml', '*.yaml')}"
                matched = True
                break
            if matched:
                break
    return found


#: 这个目录是不是被别的用途占用了（含源码等非工程对象内容）。
OCCUPIED_MARKERS = (".go", ".py", ".ts", ".js", ".java", ".rs", ".c", ".cpp", ".rb", ".php")


def is_directory_occupied(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    for path in directory.rglob("*"):
        if path.is_file() and path.suffix in OCCUPIED_MARKERS:
            return True
    return False
