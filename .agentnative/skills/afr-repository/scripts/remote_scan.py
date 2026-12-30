"""为远端扫描选择业务分支；仅在临时仓库读取 Git 对象。"""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import yaml


CONFIG_PATH = ".agentnative/config/afr-scan.yaml"
MAX_CONFIG_BYTES = 4096


def _git(repo, *args, operation, checkout=False):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_ALLOW_PROTOCOL": "file:https:ssh"}
    if checkout:
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_COUNT="0")
    try:
        proc = subprocess.run(
            ["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(repo), *args],
            capture_output=True, stdin=subprocess.DEVNULL, env=env, timeout=180, check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"{operation}失败；未回退到其他分支。") from error
    return proc.stdout


def _remote(value, relative_to):
    invalid = ValueError("远端地址须为不含凭据的 HTTPS/SSH Git 地址或现存本地仓库目录。")
    if not value or value.startswith("-") or any(ord(char) < 32 for char in value):
        raise invalid
    path = relative_to / value
    if "://" not in value and path.is_dir():
        return str(path.resolve())
    if re.fullmatch(r"(?:[\w.-]+@)?[a-zA-Z0-9][\w.-]*:[\w./-]+", value):
        return value
    parts = urlsplit(value)
    if (parts.scheme not in {"https", "ssh"} or not parts.hostname or not parts.path or parts.hostname.startswith("-")
            or parts.password is not None or (parts.scheme == "https" and parts.username is not None)
            or parts.query or parts.fragment):
        raise invalid
    return value


def _branch(repo, value):
    if (not isinstance(value, str) or not value or value in {"HEAD", "@"}
            or value.startswith(("-", "refs/")) or "\0" in value):
        raise ValueError("需要有效的业务分支短名，例如 release/1.0。")
    _git(repo, "check-ref-format", f"refs/heads/{value}", operation="校验分支名")
    return value


def _fetch(repo, branch):
    _git(repo, "fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules",
         "origin", f"refs/heads/{branch}", operation=f"读取业务分支 {branch}")
    return _git(repo, "rev-parse", "--verify", "FETCH_HEAD^{commit}", operation="解析扫描提交").decode().strip()


def _default(repo):
    lines = _git(repo, "ls-remote", "--symref", "origin", "HEAD", operation="读取远端默认分支").decode().splitlines()
    refs = [line.removeprefix("ref: refs/heads/").removesuffix("\tHEAD") for line in lines
            if line.startswith("ref: refs/heads/") and line.endswith("\tHEAD")]
    revisions = [line.split("\t")[0] for line in lines if re.fullmatch(r"([0-9a-f]{40}|[0-9a-f]{64})\tHEAD", line)]
    if len(refs) != 1 or len(revisions) != 1:
        raise ValueError("远端 HEAD 未唯一指向业务分支；请显式指定 --branch。")
    return _branch(repo, refs[0]), revisions[0]


def _configured_branch(repo, revision):
    components = CONFIG_PATH.split("/")
    for depth in range(1, len(components) + 1):
        path = "/".join(components[:depth])
        entry = _git(repo, "ls-tree", revision, "--", path, operation=f"读取配置路径 {path}")
        if not entry:
            return None
        mode, kind, oid = entry.partition(b"\t")[0].split()
        if depth < len(components):
            if kind != b"tree":
                raise ValueError(f"配置路径 {path} 不是普通目录。")
        elif mode not in {b"100644", b"100755"} or kind != b"blob":
            raise ValueError(f"{CONFIG_PATH} 不是普通文件。")
    if int(_git(repo, "cat-file", "-s", oid, operation="读取配置大小")) > MAX_CONFIG_BYTES:
        raise ValueError(f"{CONFIG_PATH} 超过 {MAX_CONFIG_BYTES} 字节。")
    raw = _git(repo, "cat-file", "blob", oid, operation="读取分支配置")
    try:
        node = yaml.compose(raw.decode("utf-8"), Loader=yaml.SafeLoader)
    except (UnicodeError, yaml.YAMLError, RecursionError) as error:
        raise ValueError(f"{CONFIG_PATH} 不是有效的 UTF-8 YAML。") from error
    if isinstance(node, yaml.MappingNode) and node.tag == "tag:yaml.org,2002:map" and len(node.value) == 1:
        key, value = node.value[0]
        if (key.value == "branch" and key.tag == value.tag == "tag:yaml.org,2002:str"
                and isinstance(value, yaml.ScalarNode)):
            return _branch(repo, value.value)
    raise ValueError(f"{CONFIG_PATH} 必须且只能包含一个字符串字段 branch。")


def _check_links(repo):
    for entry in _git(repo, "ls-files", "--stage", "-z", operation="检查快照文件边界").split(b"\0"):
        if entry.startswith(b"120000 "):
            path = repo / os.fsdecode(entry.split(b"\t", 1)[1])
            try:
                target = path.resolve()
            except (OSError, RuntimeError) as error:
                raise ValueError("快照含无法解析的符号链接。") from error
            if path.readlink().is_absolute() or not target.is_relative_to(repo) or target.is_relative_to(repo / ".git"):
                raise ValueError("快照含指向绝对路径、仓库外或 .git 的符号链接，不扫描。")


@contextmanager
def snapshot(local, remote, manual):
    """手动短路；否则仅读默认提交的标识。返回干净检出与可复现的选择来源。"""
    if any(os.environ.get(key) for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
                                           "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY")):
        raise ValueError("远端扫描需要独立 Git 环境，请清除重定向 Git 目录、工作区或索引的环境变量。")
    if remote is None:
        remote = _git(local, "remote", "get-url", "origin", operation="读取本地 origin").decode().rstrip("\n")
    remote = _remote(remote, local)
    with TemporaryDirectory(prefix="afr-remote-") as temp:
        checkout = Path(temp).resolve()
        _git(checkout, "init", "--quiet", "--template=", operation="初始化隔离仓库")
        _git(checkout, "remote", "add", "origin", remote, operation="设置只读来源")
        default = default_revision = None
        if manual is not None:
            selected, source = _branch(checkout, manual), "manual"
            revision = _fetch(checkout, selected)
        else:
            default, default_revision = _default(checkout)
            revision = _fetch(checkout, default)
            if revision != default_revision:
                raise ValueError("读取配置期间远端默认分支已变化，请重试。")
            configured = _configured_branch(checkout, revision)
            selected, source = (configured, "config") if configured is not None else (default, "default")
            if selected != default:
                revision = _fetch(checkout, selected)
        _git(checkout, "checkout", "--quiet", "--detach", revision, operation="检出选定提交", checkout=True)
        _check_links(checkout)
        yield checkout, {
            "remote": remote, "branch": selected, "source": source, "revision": revision,
            "default_branch": default, "default_revision": default_revision, "config_path": CONFIG_PATH,
        }
