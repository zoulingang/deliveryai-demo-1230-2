"""pnpm v9 锁文件的静态证据。只检查仓库声明及引用，不安装或执行代码。"""
from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

import yaml

import api_checks
import commands_detect


LOCK = "pnpm-lock.yaml"
EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")


def applies(repo: Path) -> bool:
    if not commands_detect.local_file(repo, "package.json"):
        return False
    return (any((repo / name).is_file() for name in (LOCK, "pnpm-workspace.yaml"))
            or str(commands_detect._load_json(repo / "package.json").get("packageManager", "")).startswith("pnpm@"))


def _result(status: str, observation: str, paths: list[str], **detail: Any) -> dict:
    return dict(status=status, observation=observation, paths=sorted(set(paths)),
                detail={"execution": "not_run", "source_status": status, **detail})


def _map(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ValueError("锁文件或项目配置缺少必要的映射")
    return value


def _yaml(path: Path) -> dict:
    return _map(yaml.load(path.read_bytes(), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)))


def _dependencies(package: dict) -> dict:
    """同名依赖优先使用运行时及可选依赖的声明。"""
    return {name: value for group in ("devDependencies", "dependencies", "optionalDependencies")
            for name, value in _map(package.get(group, {})).items()}


def _direct(projects: dict, importers: dict, packages: set[str], overrides: dict, paths: list[str]) -> dict:
    if projects.keys() != importers.keys():
        return _result("failed", "pnpm importers 与仓库声明的工作区范围不一致。", paths)
    count = 0
    for scope, project in projects.items():
        declared = _dependencies(project)
        locked = importers[scope]
        if declared.keys() != locked.keys():
            return _result("failed", f"pnpm 未准确覆盖 {scope} 的直接依赖。", paths)
        for name, spec in declared.items():
            entry = locked[name]
            ref = entry.get("version")
            spec = overrides.get(name, spec)
            if not isinstance(spec, str) or not spec or spec != entry.get("specifier") or not isinstance(ref, str):
                return _result("failed", f"{scope} 的 {name} 与锁文件声明不一致。", paths)
            if ref.startswith("link:"):
                target = posixpath.normpath(posixpath.join(scope, ref[5:]))
                if target == scope:
                    return _result("failed", f"{scope} 的 {name} 指回自身。", paths,
                                   importer=scope, dependency=name, reason="self_link")
                valid = projects.get(target, {}).get("name") == name
            else:
                # 只核对 specifier 和已固定的包记录，不重新解析版本范围。
                base = ref.split("(", 1)[0]
                if spec.startswith("npm:"):
                    valid = base in packages and spec[4:].startswith(base.rpartition("@")[0] + "@")
                else:
                    valid = not spec.startswith("workspace:") and f"{name}@{base}" in packages
                    if EXACT.fullmatch(spec.removeprefix("=")):
                        valid = valid and base == spec.removeprefix("=")
            if not valid:
                return _result("failed", f"{scope} 的 {name} 缺少固定包记录或有效工作区链接。", paths)
        count += len(declared)
    if not count:
        return _result("unknown", "未发现可核验的直接依赖。", paths)
    return _result("passed", f"pnpm 已锁定 {len(projects)} 个项目的 {count} 条直接依赖。", paths,
                   importers=len(projects), direct_dependencies=count)


def _transitive(importers: dict, snapshots: dict, packages: set[str]) -> dict:
    # 引用可能包含 peer 后缀，也可能已经带有实际包名。
    def resolved(name: str, ref: str) -> bool:
        return isinstance(ref, str) and (f"{name}@{ref}" in snapshots or ref in snapshots)

    refs = ((name, entry.get("version")) for deps in importers.values() for name, entry in deps.items())
    roots = [(name, ref) for name, ref in refs if not str(ref).startswith("link:")]
    if not roots:
        return _result("unknown", "未发现可核验的外部依赖快照。", [LOCK])
    if not all(resolved(name, ref) for name, ref in roots):
        return _result("failed", "pnpm 直接依赖无法关联到锁定的快照。", [LOCK])
    edges = 0
    for key, snapshot in snapshots.items():
        if not isinstance(key, str) or key.split("(", 1)[0] not in packages:
            return _result("failed", "pnpm 快照缺少固定版本的包记录。", [LOCK])
        deps = _dependencies(_map(snapshot))
        if not all(resolved(name, ref) for name, ref in deps.items()):
            return _result("failed", "pnpm 传递依赖指向不存在的快照。", [LOCK])
        edges += len(deps)
    return _result("passed", f"pnpm 的 {len(snapshots)} 个快照及 {edges} 条传递引用可解析。", [LOCK],
                   snapshots=len(snapshots), transitive_edges=edges)


def _install(repo: Path, project: dict, ci: dict[str, list[str]], status: str) -> dict:
    scripts = commands_detect.node_scripts(project)
    local = {"package.json": [scripts[k] for k in ("bootstrap", "setup", "init") if k in scripts]}
    for name in ("README.md", "AGENTS.md"):
        path = commands_detect.local_file(repo, name)
        if path:
            local[name] = list(commands_detect.documented_commands(path.read_text(encoding="utf-8")))
            for line in local[name]:
                if re.fullmatch(r"\./[\w./-]+\.sh", line):
                    script = commands_detect.local_file(repo, line)
                    if script and script.stat().st_mode & 0o111:
                        local[line[2:]] = [script.read_text(encoding="utf-8")]
    paths = [LOCK, "package.json"]

    def frozen(sources: dict[str, list[str]]) -> set[str]:
        runners = set()
        for source, values in sources.items():
            for line in values:
                if "<<" in line or "||" in line:
                    continue
                for argv in api_checks.APITrace.segments(line.strip().removeprefix("$ ")):
                    if len(argv) < 2 or argv[0] not in ("emo", "pnpm") or argv[1] not in ("install", "i"):
                        continue
                    paths.append(source)
                    flags = [v for v in argv[2:] if v not in ("--offline", "--prefer-offline")]
                    if flags not in (["--frozen-lockfile"], ["--frozen-lockfile=true"]):
                        return set()
                    runners.add(argv[0])
        return runners

    dev, pipeline = frozen(local), frozen(ci)
    issues = [] if status == "passed" else ["锁文件尚未通过全部依赖核对"]
    if not dev or dev != pipeline:
        issues.append("未找到本地和 CI 同工具显式 --frozen-lockfile 安装的证据")
    if issues:
        return _result("unknown" if status == "unknown" else "failed", "，".join(issues) + "。", paths)
    return _result("passed", "本地与 CI 配置了相同的冻结安装命令，未实际安装。", paths)


def checks(repo: Path, ci: dict[str, list[str]]) -> dict[str, dict]:
    paths = [LOCK, "package.json"]

    def all_results(status: str, message: str) -> dict:
        return {key: _result(status, message, paths) for key in ("C1", "C2", "C3")}

    path = commands_detect.local_file(repo, LOCK)
    if not path:
        return all_results("failed", "未找到仓库内可读取的 pnpm-lock.yaml 普通文件。")
    errors = (ValueError, OSError, RecursionError, yaml.YAMLError)
    try:
        lock = _yaml(path)
        if str(lock.get("lockfileVersion")) != "9.0":
            return all_results("unknown", "当前只支持 pnpm 锁文件格式 9.0。")
        importers = {scope: {name: _map(item) for name, item in _dependencies(_map(group)).items()}
                     for scope, group in _map(lock.get("importers")).items()}
        packages = {key for key, record in _map(lock.get("packages", {})).items()
                    if isinstance(key, str) and isinstance(record, dict) and EXACT.fullmatch(key.rpartition("@")[2])}
    except errors:
        return all_results("failed", "pnpm-lock.yaml 无法解析或缺少必要字段。")
    try:
        projects = commands_detect.node_projects(repo, strict=True)
        paths += [f"{scope}/package.json" for scope in projects if scope != "."]
        paths += [n for n in ("pnpm-workspace.yaml", "eden.monorepo.json") if commands_detect.local_file(repo, n)]
        overrides = _map(_map(projects["."].get("pnpm", {})).get("overrides", {}))
        if "pnpm-workspace.yaml" in paths:
            overrides = _map(_yaml(repo / "pnpm-workspace.yaml").get("overrides", overrides))
    except errors:
        return all_results("unknown", "无法完整解析 pnpm 工作区配置或项目清单。")
    try:
        if overrides != lock.get("overrides", {}):
            direct = _result("failed", "pnpm overrides 与仓库配置不一致。", paths)
        else:
            direct = _direct(projects, importers, packages, overrides, paths)
    except errors:
        direct = _result("failed", "pnpm 直接依赖声明结构无效。", paths)
    try:
        transitive = _transitive(importers, _map(lock.get("snapshots")), packages)
    except errors:
        transitive = _result("failed", "pnpm 锁文件缺少有效的快照或包记录。", [LOCK])
    statuses = {direct["status"], transitive["status"]}
    status = "failed" if "failed" in statuses else "unknown" if "unknown" in statuses else "passed"
    try:
        install = _install(repo, projects["."], ci, status)
    except errors:
        install = _result("unknown", "无法完整读取本地安装或 CI 入口。", paths)
    return {"C1": direct, "C2": transitive, "C3": install}
