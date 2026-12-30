"""统一命令执行；不改变调用者的写入授权。"""
from __future__ import annotations
import subprocess
import time
from pathlib import Path
import re
import shutil
from typing import overload


DIAGNOSTIC_TAIL_LINES = 200
DIAGNOSTIC_TAIL_CHARS = 16_000


def diagnostic_tail(result: dict) -> str:
    """返回有界、脱敏的失败输出，供结构化报告定位首个真实错误。"""
    sections = []
    for stream in ("stdout", "stderr"):
        value = str(result.get(stream) or "").strip()
        if value:
            sections.append(f"--- {stream} ---\n{value}")
    text = "\n".join(sections)
    if not text:
        return ""
    text = "\n".join(text.splitlines()[-DIAGNOSTIC_TAIL_LINES:])[-DIAGNOSTIC_TAIL_CHARS:]
    text = re.sub(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)\S+", r"\1***", text)
    text = re.sub(
        r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*[=:]\s*)\S+",
        r"\1***",
        text,
    )
    text = re.sub(r"://[^/\s:@]+:[^/\s@]+@", "://***@", text)
    return re.sub(
        r"(?s)-----BEGIN [^-\n]*PRIVATE KEY-----.*?-----END [^-\n]*PRIVATE KEY-----",
        "[redacted private key]",
        text,
    )


def toolchain_mismatch(repo: Path) -> str | None:
    """对精确版本锁做廉价预检，避免用错误运行时启动昂贵的全量验证。"""
    probes = (
        (".go-version", "go", ["go", "version"], r"go(\d+\.\d+(?:\.\d+)?)"),
        (".python-version", "python3", ["python3", "--version"], r"Python (\d+\.\d+(?:\.\d+)?)"),
        (".node-version", "node", ["node", "--version"], r"v(\d+\.\d+(?:\.\d+)?)"),
    )
    for pin, executable, argv, pattern in probes:
        path = repo / pin
        if not path.is_file():
            continue
        expected = path.read_text(encoding="utf-8").strip().lstrip("v")
        if not expected or shutil.which(executable) is None:
            continue
        probe = subprocess.run(argv, cwd=repo, capture_output=True, text=True, timeout=10, check=False)
        match = re.search(pattern, probe.stdout + probe.stderr)
        if match and match.group(1) != expected:
            return f"工具链版本不匹配：{pin} 要求 {expected}，当前 {executable} 是 {match.group(1)}"
    if not (repo / ".go-version").is_file() and (repo / "go.mod").is_file() and shutil.which("go"):
        content = (repo / "go.mod").read_text(encoding="utf-8")
        toolchain = re.search(r"(?m)^toolchain\s+go(\d+\.\d+(?:\.\d+)?)\s*$", content)
        directive = re.search(r"(?m)^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", content)
        expected = (toolchain or directive).group(1) if toolchain or directive else None
        if expected:
            probe = subprocess.run(["go", "version"], cwd=repo, capture_output=True, text=True, timeout=10, check=False)
            actual = re.search(r"go(\d+\.\d+(?:\.\d+)?)", probe.stdout + probe.stderr)
            # go 1.20 是语言/工具链族约束；toolchain go1.20.14 是精确工具链约束。
            exact = toolchain is not None
            matches = actual and (actual.group(1) == expected if exact else actual.group(1).startswith(expected + ".") or actual.group(1) == expected)
            if actual and not matches:
                source = "go.mod toolchain" if exact else "go.mod go"
                return f"工具链版本不匹配：{source} 要求 {expected}，当前 go 是 {actual.group(1)}"
    return None


#: 非通过结果的稳定原因代码。status 仍只有 passed/failed；reason 区分“跑了但失败”和“没跑成”，
#: 让 Evidence、verify 和 trace 不把超时或缺命令误报成测试真失败。
REASON_COMMAND_FAILED = "command-failed"          # 命令跑完，非零退出：真实失败
REASON_TIMEOUT = "timeout"                        # 到达时间上限，未得出结论
REASON_NOT_EXECUTABLE = "not-executable"          # 可执行文件不存在或无法启动
REASON_TOOLCHAIN_MISMATCH = "toolchain-version-mismatch"  # 预检拦下，未启动命令
FAILURE_REASONS = (REASON_COMMAND_FAILED, REASON_TIMEOUT, REASON_NOT_EXECUTABLE, REASON_TOOLCHAIN_MISMATCH)
#: 未在 Manifest 声明 commands.<name>.timeout_seconds 时的单条命令上限（秒）。
DEFAULT_TIMEOUT = 1800
MAX_TIMEOUT = 86400


def _text(value) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def run(repo: Path, argv: list[str], timeout: int = DEFAULT_TIMEOUT) -> dict:
    started = time.monotonic()
    elapsed = lambda: round(time.monotonic() - started, 3)
    try:
        mismatch = toolchain_mismatch(repo)
    except (OSError, subprocess.TimeoutExpired) as error:
        # 预检自身起不来，说明运行时不可用；不能把它记成被测命令超时。
        return dict(status="failed", argv=argv, exit_code=None, stdout="", stderr=f"工具链预检失败：{error}",
                    reason=REASON_NOT_EXECUTABLE, duration_seconds=elapsed())
    if mismatch:
        return dict(status="failed", argv=argv, exit_code=None, stdout="", stderr=mismatch,
                    reason=REASON_TOOLCHAIN_MISMATCH, duration_seconds=elapsed())
    try:
        result = subprocess.run(argv, cwd=repo, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        # 到达上限不是测试失败：保留已捕获的输出，原因写成稳定代码并带上限，便于据实测调整。
        stderr = "\n".join(part for part in (_text(error.stderr).rstrip(), str(error)) if part)
        return dict(status="failed", argv=argv, exit_code=None, stdout=_text(error.stdout), stderr=stderr,
                    reason=REASON_TIMEOUT, timeout_seconds=timeout, duration_seconds=elapsed())
    except OSError as error:
        return dict(status="failed", argv=argv, exit_code=None, stdout="", stderr=str(error),
                    reason=REASON_NOT_EXECUTABLE, duration_seconds=elapsed())
    payload = dict(status="passed" if result.returncode == 0 else "failed",
                   argv=argv, exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr,
                   duration_seconds=elapsed())
    if result.returncode != 0:
        payload["reason"] = REASON_COMMAND_FAILED
    return payload


@overload
def command_timeout(entry, default: int) -> int: ...
@overload
def command_timeout(entry, default: None) -> int | None: ...
def command_timeout(entry, default: int | None) -> int | None:
    """Manifest commands.<name>.timeout_seconds 优先；缺失或非法时回落到调用方默认值。"""
    value = entry.get("timeout_seconds") if isinstance(entry, dict) else None
    # 与 manifest.schema.json 的 1–86400 一致；越界值由 Schema 校验报告，这里不悄悄采用。
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_TIMEOUT:
        return value
    return default


def public(result: dict) -> dict:
    payload = {key: value for key, value in result.items() if key not in {"stdout", "stderr"}}
    if result.get("status") == "failed" and (tail := diagnostic_tail(result)):
        payload["output_tail"] = tail
    return payload
