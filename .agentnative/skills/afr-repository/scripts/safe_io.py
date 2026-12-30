"""排他创建、并发修改检测和原子替换。

create_problem / replace_problem / encoding_problem 是写入前置条件的唯一定义：计划阶段用
encoding_problem 把改不了的文件转人工，批量写入先用前两者整体预检，replace 自己也调用同一份，
计划、预检与实际写入不会各说各话。
"""
import errno
import os
import tempfile
from pathlib import Path
from object_store import inside

# 文件系统不支持硬链接时的错误码；只有这些情况退回非原子的直接排他写。
_NO_HARDLINK = {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EMLINK}


def create_problem(repo: Path, relative: str) -> str | None:
    """create 当前能否成功；不能时返回原因。只做预检，排他性仍以 create 的原子 link 为准。"""
    try:
        path = inside(repo, relative)
    except ValueError as error:
        return str(error)
    if os.path.lexists(path):                          # 含悬空符号链接：create 一样会拒绝
        return f"目标已存在，create 不覆盖：{relative}"
    for parent in path.parents:
        if parent == repo or not parent.is_relative_to(repo):
            break
        if os.path.lexists(parent) and not parent.is_dir():
            return f"上级路径不是目录，无法创建：{relative}"
    return None


def create(repo: Path, relative: str, content: str) -> None:
    """排他且原子地创建文件：目标已存在时 FileExistsError，写入中断不会留下残缺的目标文件。"""
    path = inside(repo, relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".agent-ready-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(name, 0o644)
        try:
            # link 在目标已存在（含符号链接）时失败，且落地瞬间内容已完整：排他与原子同时成立。
            os.link(name, path)
        except OSError as error:
            if error.errno not in _NO_HARDLINK:
                raise
            _create_direct(path, content)
    finally:
        os.unlink(name)


def _create_direct(path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o644), "w", encoding="utf-8") as handle:
        handle.write(content)


def newline_style(raw: bytes) -> str | None:
    """返回 "lf" 或 "crlf"；混用或孤立 CR 时返回 None，表示无法逐字节还原。"""
    crlf = raw.count(b"\r\n")
    if crlf == 0 and b"\r" not in raw:
        return "lf"
    if crlf == raw.count(b"\n") == raw.count(b"\r"):
        return "crlf"
    return None


def encoding_problem(raw: bytes, relative: str) -> str | None:
    """已有文件能否被改写后逐字节还原锚点外内容；不能时返回原因。计划阶段与写入预检共用。

    计划内容按 UTF-8、通用换行读取计算：非 UTF-8 文件会被读成空串、算出整页新内容；
    混用换行的文件写回时无法恢复原换行。两者都只能交给人处理。
    """
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return f"文件不是 UTF-8 文本，拒绝改写：{relative}（转为 UTF-8 后重跑）"
    if newline_style(raw) is None:
        return f"文件混用 CRLF 与 LF，拒绝改写：{relative}（统一换行后重跑）"
    return None


def replace_problem(repo: Path, relative: str, expected: str, current: str | None = None) -> str | None:
    """replace 当前能否成功；不能时返回原因。

    current 给出时代表同一批写入里先前动作将写成的内容，用它代替磁盘内容比对 expected。
    """
    try:
        path = inside(repo, relative)
    except ValueError as error:
        return str(error)
    if path.is_symlink():
        return f"拒绝替换符号链接：{relative}"
    if not path.is_file():
        return f"文件在计划后被删除或不是普通文件，请重新生成计划：{relative}"
    try:
        raw = path.read_bytes()
    except OSError as error:
        return f"无法读取：{relative}（{error}）"
    problem = encoding_problem(raw, relative)
    if problem:
        return problem
    actual = path.read_text(encoding="utf-8")
    if (actual if current is None else current) != expected:
        return f"文件在计划后发生变化，请重新生成计划：{relative}"
    return None


def replace(repo: Path, relative: str, content: str, expected: str) -> None:
    problem = replace_problem(repo, relative, expected)
    if problem:
        raise ValueError(problem)
    path = inside(repo, relative)
    style = newline_style(path.read_bytes())
    if style == "crlf":
        content = content.replace("\r\n", "\n").replace("\n", "\r\n")
    fd, name = tempfile.mkstemp(prefix=".agent-ready-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        os.chmod(name, path.stat().st_mode)
        if path.read_text(encoding="utf-8") != expected:
            raise ValueError(f"文件在写入前发生变化：{relative}")
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
