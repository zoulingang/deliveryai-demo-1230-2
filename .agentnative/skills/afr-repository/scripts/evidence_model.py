"""证据内容摘要、适用性判定与不可变字段基线的共享实现。"""
from pathlib import Path
from typing import Any
import hashlib
import re
import subprocess

#: 不参与实现摘要的外部引用：PR、MR、commit、构建、发布与 URL。
EXTERNAL_REFERENCE = re.compile(r"^(PR|MR|commit|build|release|https?)[:/]", re.IGNORECASE)
#: 失效原因里每类文件最多点名几个，其余只给总数。
REASON_PATH_LIMIT = 5
#: 推断引用增删时最多重算几次摘要；超出只尝试整体假设，避免大 Delivery 上的组合爆炸。
REFERENCE_TRIAL_LIMIT = 64
#: Evidence Schema 中声明“记录后不得改写”的注解关键字。规则在 Schema 里，代码只读取它。
IMMUTABLE_KEYWORD = "x-afr-immutable"
GIT_TIMEOUT = 30
SUBJECT_MISMATCH = "subject_revision 与当前实现声明不一致"


def object_revision(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def local_references(references: list[str]) -> list[str]:
    return sorted({reference.split("#", 1)[0] for reference in references if not EXTERNAL_REFERENCE.match(reference)})


def implementation_revision(repo: Path, references: list[str]) -> str | None:
    local_paths = local_references(references)
    if not local_paths or any(not (repo / relative).is_file() for relative in local_paths):
        return None
    digest = hashlib.sha256()
    for relative in local_paths:
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update((repo / relative).read_bytes())
        digest.update(b"\0")
    return "sha256:" + digest.hexdigest()


def _named(paths: list[str]) -> str:
    shown = ", ".join(paths[:REASON_PATH_LIMIT])
    return shown if len(paths) <= REASON_PATH_LIMIT else f"{shown} 等共 {len(paths)} 个"


def _recorded_state(repo: Path, relative: str, digest: Any) -> str:
    """same：内容与记录一致；changed：内容不同；missing：文件不存在或不可读。"""
    from object_store import inside
    try:
        path = inside(repo, relative)
    except ValueError:
        return "missing"
    if not path.is_file():
        return "missing"
    return "same" if object_revision(path) == digest else "changed"


def _reference_delta(repo: Path, target: Any, kept: list[str], candidates: list[str],
                     requirement: str | None) -> tuple[list[str], list[str]] | None:
    """找出能重算出记录时 subject_revision 的引用集合差异，返回 (新加入, 已移出)。

    只在所有相关文件内容与记录一致时调用，此时当前内容就是记录时的内容，重算结果可以直接
    和 Evidence 比较。input_revisions 同时含 Requirement 和额外 --input，单看键名分不清哪些
    曾是实现引用；只有重算命中才下结论，命中不了就不说，不猜。
    """
    trials: list[tuple[tuple[str, ...], tuple[str, ...]]] = [((), ())]
    singles = [((), (item,)) for item in candidates] + [((item,), ()) for item in kept]
    trials += singles[:REFERENCE_TRIAL_LIMIT]
    trials += [((), tuple(item for item in candidates if item != requirement)), ((), tuple(candidates))]
    seen: set[frozenset[str]] = set()
    for dropped, restored in trials:
        old = (set(kept) - set(dropped)) | set(restored)
        key = frozenset(old)
        if not old or key in seen:
            continue
        seen.add(key)
        if implementation_revision(repo, sorted(old)) == target:
            return sorted(dropped), sorted(restored)
    return None


def subject_change_reason(repo: Path, evidence: dict[str, Any], references: Any,
                          requirement_path: Path | None = None) -> str | None:
    """用 Evidence 的 input_revisions 点名 subject_revision 变化的来源；无法确定时返回 None。

    record-evidence 把每个本地实现引用的摘要都写进了 input_revisions，所以：
    - 当前引用在记录里、摘要不同 → 内容已变化；文件不存在 → 已不存在；
    - 当前引用不在记录里 → 记录时不是引用，属于新加入；
    - 已移出的引用只能靠重算原 subject_revision 确认（见 _reference_delta）。
    这里只改进原因文本，不改变失效判定。
    """
    recorded = evidence.get("input_revisions")
    if not isinstance(recorded, dict) or not recorded or not isinstance(references, list):
        return None
    try:
        current = local_references(references)
    except TypeError:
        return None
    changed: list[str] = []
    missing: list[str] = []
    added: list[str] = []
    for relative in current:
        if relative not in recorded:
            added.append(relative)
            continue
        state = _recorded_state(repo, relative, recorded[relative])
        if state == "changed":
            changed.append(relative)
        elif state == "missing":
            missing.append(relative)
    removed: list[str] = []
    unresolved = False
    if not changed and not missing:
        requirement = None
        if requirement_path is not None:
            try:
                requirement = requirement_path.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                requirement = None
        current_set = set(current)
        kept = [relative for relative in current if relative in recorded]
        candidates = sorted(relative for relative in recorded if relative not in current_set
                            and _recorded_state(repo, relative, recorded[relative]) == "same")
        delta = _reference_delta(repo, evidence.get("subject_revision"), kept, candidates, requirement)
        if delta is None:
            unresolved = True
        else:
            added = sorted(set(added) | set(delta[0]))
            removed = delta[1]
    parts = []
    if changed:
        parts.append(f"引用文件内容已变化：{_named(changed)}")
    if missing:
        parts.append(f"引用文件已不存在：{_named(missing)}")
    if added:
        parts.append(f"新加入的引用：{_named(added)}")
    if removed:
        parts.append(f"已移出的引用：{_named(removed)}")
    if not parts:
        return None
    if unresolved:
        parts.append("其余差异无法从 input_revisions 确定")
    return f"{SUBJECT_MISMATCH}（{'；'.join(parts)}）"


def evidence_state(repo: Path, evidence: dict[str, Any], requirement_path: Path, subject_revision: str | None,
                   references: list[str] | None = None) -> tuple[str, str]:
    if evidence.get("spec_revision") != object_revision(requirement_path):
        return "stale", "spec_revision 与当前 Requirement 内容不一致"
    if subject_revision and evidence.get("subject_revision") != subject_revision:
        return "stale", subject_change_reason(repo, evidence, references, requirement_path) or SUBJECT_MISMATCH
    if evidence.get("inputs_stable") is False:
        return "stale", "验证期间输入发生变化"
    for relative, digest in evidence.get("input_revisions", {}).items():
        from object_store import inside
        try:
            path = inside(repo, relative)
        except ValueError:
            return "invalid", "验证输入在仓库之外"
        if not path.is_file():
            return "invalid", f"验证输入不存在：{relative}"
        if object_revision(path) != digest:
            return "stale", f"验证输入已变化：{relative}"
    artifact = evidence.get("artifact")
    if not isinstance(artifact, dict):
        return "invalid", "缺少 artifact"
    if artifact.get("path"):
        artifact_path = repo / str(artifact["path"])
        # 产物是执行副产品，默认不入库；缺失属正常状态，不改变结论有效性。
        # 只有产物仍在、但内容与记录的 digest 不符时，才说明记录被替换。
        if artifact_path.is_file():
            digest = artifact.get("digest")
            if digest and digest != object_revision(artifact_path):
                return "invalid", "Artifact digest 不一致"
    elif artifact.get("uri"):
        return "unknown", "外部 Artifact 未配置离线验证器"
    else:
        return "invalid", "Artifact 必须提供 path 或 uri"
    return str(evidence.get("result")), "Evidence 适用于当前声明版本"



def superseded_acceptance(listed: list[str], index: dict, repo: Path, requirement_path: Path, subject_revision: str | None) -> dict[str, set[str]]:
    result = {}
    for eid in listed:
        new = index.get(eid, {}).get("data", {})
        if not new or evidence_state(repo, new, requirement_path, subject_revision)[0] not in {"passed", "failed"}:
            continue
        for old_id in new.get("supersedes", []):
            old = index.get(old_id, {}).get("data", {})
            if (old_id != eid and old_id in listed and new.get("inputs_stable", True)
                    and old.get("created_at", "") < new.get("created_at", "")
                    and all(old.get(k) == new.get(k) for k in
                            ("requirement", "method", "environment", "spec_revision", "subject_revision"))):
                result.setdefault(old_id, set()).update(new.get("acceptance", []))
    return result


def immutable_fields(schema: dict[str, Any]) -> list[str]:
    """按 Schema 声明顺序返回带不可变注解的顶层字段。"""
    properties = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(properties, dict):
        return []
    return [name for name, spec in properties.items() if isinstance(spec, dict) and spec.get(IMMUTABLE_KEYWORD) is True]


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(["git", "-C", str(repo), "-c", "core.quotePath=false", "--literal-pathspecs", *args],
                              input=stdin, capture_output=True, timeout=GIT_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _parse_batch(output: bytes, count: int) -> list[bytes | None]:
    """解析 git cat-file --batch 输出；缺失的对象为 None。"""
    contents: list[bytes | None] = []
    offset = 0
    for _ in range(count):
        end = output.find(b"\n", offset)
        if end < 0:
            contents.append(None)
            continue
        header = output[offset:end].split(b" ")
        offset = end + 1
        if len(header) != 3 or not header[2].isdigit():
            contents.append(None)
            continue
        size = int(header[2])
        contents.append(output[offset:offset + size])
        offset += size + 1
    return contents


def first_added_versions(repo: Path, relatives: list[str]) -> tuple[dict[str, tuple[str, bytes]], dict[str, int]]:
    """取每个文件沿 HEAD first-parent 历史首次被添加时的提交与内容，作为不可变字段的基线。

    返回 (baselines, skipped)：baselines[相对路径] = (提交 SHA, 文件内容)；skipped 按原因计数。
    合并提交按它相对第一父提交的差异计入，所以并行分支各自新增同名文件、合并时保留一侧的情况，
    以当前分支上实际落地的版本为基线。拿不到可信基线一律跳过、只计数：非 git 仓库、git 不可用、
    尚无提交、未跟踪或未提交、首次出现在浅克隆边界上（真正的首次提交不在本地）。
    git 进程数固定为 3（rev-parse、log、cat-file），不随文件数增长。只读。
    """
    relatives = sorted(set(relatives))
    if not relatives:
        return {}, {}

    def skip_all(reason: str) -> tuple[dict, dict[str, int]]:
        return {}, {reason: len(relatives)}

    probe = _git(repo, "rev-parse", "--show-prefix", "--is-shallow-repository", "--git-path", "shallow")
    if probe is None:
        return skip_all("git-unavailable")
    if probe.returncode != 0:
        return skip_all("not-git-repository")
    lines = probe.stdout.decode("utf-8", "surrogateescape").split("\n")
    if len(lines) < 3:
        return skip_all("git-unavailable")
    prefix, shallow_flag, shallow_file = lines[0], lines[1].strip(), lines[2].strip()
    boundaries: set[str] = set()
    if shallow_flag == "true":
        shallow_path = Path(shallow_file) if Path(shallow_file).is_absolute() else repo / shallow_file
        try:
            boundaries = set(shallow_path.read_text(encoding="utf-8").split())
        except OSError:
            return skip_all("shallow-boundary")

    wanted = {prefix + relative: relative for relative in relatives}
    directories = sorted({Path(relative).parent.as_posix() for relative in relatives})
    log = _git(repo, "log", "--first-parent", "--reverse", "--no-renames", "--diff-filter=A", "--name-only",
               "--format=%x00%H", "HEAD", "--", *directories)
    if log is None:
        return skip_all("git-unavailable")
    if log.returncode != 0:
        return skip_all("no-history")
    first: dict[str, str] = {}
    commit = None
    for line in log.stdout.decode("utf-8", "surrogateescape").splitlines():
        if line.startswith("\0"):
            commit = line[1:].strip()
        elif commit and line in wanted and wanted[line] not in first:
            first[wanted[line]] = commit

    skipped: dict[str, int] = {}
    targets = []
    for relative in relatives:
        if relative not in first:
            skipped["untracked"] = skipped.get("untracked", 0) + 1
        elif first[relative] in boundaries:
            skipped["shallow-boundary"] = skipped.get("shallow-boundary", 0) + 1
        else:
            targets.append(relative)
    if not targets:
        return {}, skipped
    request = "".join(f"{first[relative]}:{prefix}{relative}\n" for relative in targets).encode("utf-8", "surrogateescape")
    batch = _git(repo, "cat-file", "--batch", stdin=request)
    if batch is None or batch.returncode != 0:
        skipped["baseline-unreadable"] = skipped.get("baseline-unreadable", 0) + len(targets)
        return {}, skipped
    baselines: dict[str, tuple[str, bytes]] = {}
    for relative, content in zip(targets, _parse_batch(batch.stdout, len(targets))):
        if content is None:
            skipped["baseline-unreadable"] = skipped.get("baseline-unreadable", 0) + 1
        else:
            baselines[relative] = (first[relative], content)
    return baselines, skipped
