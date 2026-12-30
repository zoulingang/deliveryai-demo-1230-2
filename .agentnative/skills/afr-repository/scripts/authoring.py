#!/usr/bin/env python3
"""对象生成命令：把格式复杂度从人转移到工具。

设计边界：
- `new` 只生成**结构**正确的骨架，语义字段留占位，由人填写。工具不编造需求。
- `record-evidence` 在**真正执行验证时**生成 Evidence，四个摘要全部算出来，
  因此不存在手工同步 sha256 的问题。
- 绝不自动改写已有 Evidence 的 spec_revision / subject_revision：
  那两个字段记录「这份证据当初是对着哪个版本做的」，事后改写等于伪造证据。
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import md_objects
import evidence_model
import execution
import object_store
import safe_io

PLACEHOLDER = "[待确认]"

OBJECT_KINDS = ("requirement", "delivery", "policy", "waiver", "adr")
ID_PREFIX = {"requirement": "REQ", "delivery": "DLV", "evidence": "EVD",
             "policy": "POL", "waiver": "WVR", "adr": "ADR"}
SOURCE_KEY = {"requirement": "requirements", "delivery": "deliveries", "evidence": "evidence",
              "policy": "policies", "waiver": "waivers", "adr": "adrs"}


#: 每个对象文件开头都声明自己的维护契约，让人和 Agent 打开文件就知道能不能改。
MAINTENANCE_NOTICE = {
    "human": [
        "本文件由**人**维护。agent-friendly-repo 只校验和汇总，不会改写这里的内容。",
        "无法从仓库事实确认的内容保持 `[待确认]`；Agent 可以起草，但不能自行批准。",
    ],
    "delivery": [
        "本文件**人机混合**维护。",
        "即时模式下 implementation.revision 和 verification.evidence 留空，记录模式由 record-evidence 写入。",
        "人维护：change、scope、non_goals、known_gaps、owner、release。",
    ],
    "generated": [
        "本文件由 `agent-friendly-repo record-evidence` 在执行验证时生成。",
        "**不要手工编辑**：spec_revision、subject_revision 和 artifact.digest 记录的是",
        "当时的真实版本，事后改写等于伪造证据。需要新结论请重新运行验证。",
    ],
}


class AuthoringError(Exception):
    """用户可修复的生成错误。"""


def dump_object(data: dict[str, Any], kind: str) -> str:
    """写成带注释头的 YAML。JSON 不支持注释，承载不了维护契约。"""
    import yaml
    header = "\n".join(f"# {line}" for line in MAINTENANCE_NOTICE[kind])
    body = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100)
    return f"{header}\n\n{body}"


def rewrite_object(path: Path, data: dict[str, Any], fallback_kind: str) -> str:
    """改写已有对象时保留它原本的注释头，不把人写的说明冲掉。"""
    import yaml
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    lines = existing.splitlines()
    header: list[str] = []
    for line in lines:
        if line.startswith("#"):
            header.append(line)
        elif not line.strip() and header:
            break
        else:
            break
    body = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100)
    if not header:
        header = [f"# {line}" for line in MAINTENANCE_NOTICE[fallback_kind]]
    return "\n".join(header) + "\n\n" + body


def _digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def slug(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", text.upper()).strip("-")


def target_dir(repo: Path, manifest: dict, kind: str) -> Path:
    try:
        return object_store.target_dir(repo, manifest, SOURCE_KEY[kind])
    except ValueError as error:
        raise AuthoringError(str(error)) from error

def allocate_id(repo: Path, manifest: dict[str, Any], kind: str, scope: str | None) -> str:
    """在已有对象里找下一个空闲编号；ID 不复用已删除对象的号。"""
    directory = target_dir(repo, manifest, kind)
    prefix = ID_PREFIX[kind]
    stem = f"{prefix}-{slug(scope)}-" if scope else f"{prefix}-"
    used: set[int] = set()
    pattern = re.compile(rf"^{re.escape(stem)}(\d+)")
    if directory.is_dir():
        for path in directory.iterdir():
            match = pattern.match(path.name)
            if match:
                used.add(int(match.group(1)))
    if kind == "adr":                                  # ADR 是全局顺序号，不带 scope
        number = max(used, default=0) + 1
        return f"ADR-{number:03d}"
    number = 1
    while number in used:
        number += 1
    return f"{stem}{number:03d}"


def manifest_owner(manifest: dict[str, Any]) -> str:
    owner = (manifest.get("repository") or {}).get("owner")
    return owner if owner and owner not in {"unresolved", PLACEHOLDER} else PLACEHOLDER


#: 人手写的对象用 markdown：正文是散文，frontmatter 只放机器必须读的短字段。
MARKDOWN_KINDS = {"requirement", "policy", "adr"}


def skeleton(kind: str, object_id: str, owner: str, title: str, extra: dict[str, Any]) -> Any:
    """结构完整、schema 合法的骨架。语义字段留占位由人填。"""
    if kind == "requirement":
        return md_objects.requirement_skeleton(object_id, title, owner, PLACEHOLDER)
    if kind == "policy":
        return md_objects.policy_skeleton(object_id, title, owner, PLACEHOLDER)
    if kind == "delivery":
        return {
            "schema_version": 1, "id": object_id, "requirement": extra["requirement"],
            "owner": owner, "current": True,
            "change": {"reference": PLACEHOLDER, "scope": [PLACEHOLDER], "non_goals": [PLACEHOLDER]},
            "implementation": {"status": "not_started", "revision": "", "references": []},
            "verification": {"evidence": [], "not_applicable": False, "reason": ""},
            "release": {"status": "unknown", "environments": [],
                        "reason": "尚未接入发布系统，发布状态无法从仓库确认。"},
            "known_gaps": [],
        }
    if kind == "waiver":
        # follow_up 是字符串、expires_at 是日期：放 [待确认] 会让每个生成的骨架 schema 非法。
        # 到期日按 assets/repo-template 的约定填 2099-01-01，由申请人改成真实窗口；
        # approved_by 保持 [待确认]，Agent 不得批准，所以它不会在未审批时被当成生效例外。
        return {
            "schema_version": 1, "id": object_id, "policy": extra["policy"],
            "scope": [PLACEHOLDER], "reason": PLACEHOLDER, "impact": PLACEHOLDER,
            "approved_by": PLACEHOLDER, "compensating_controls": [PLACEHOLDER],
            "expires_at": "2099-01-01", "follow_up": PLACEHOLDER,
        }
    frontmatter = "\n".join([
        "---", "schema_version: 1", f"id: {object_id}", f"title: {title}", f"owner: {owner}",
        "status: proposed", "requirements: []", "policies: []", "---",
    ])
    return "\n".join([frontmatter, "",
                      "<!-- " + MAINTENANCE_NOTICE["human"][0].replace("**", "") + " -->", "",
                      f"# {object_id}：{title}", "",
                      "## 背景", "", PLACEHOLDER, "", "## 决策", "", PLACEHOLDER, "",
                      "## 考虑过的方案", "", f"1. {PLACEHOLDER}", "", "## 后果", "", PLACEHOLDER, ""])


def write_object(repo: Path, manifest: dict[str, Any], kind: str, title: str,
                 scope: str | None, extra: dict[str, Any]) -> dict[str, Any]:
    object_id = allocate_id(repo, manifest, kind, scope)
    directory = target_dir(repo, manifest, kind)
    suffix = ".md" if kind in MARKDOWN_KINDS else ".yaml"
    # ADR 带标题后缀便于在目录里扫读；REQ/POL 用纯 ID，保持文件名与 ID 一一对应。
    # slug 只保留 ASCII，中文标题会被过滤成空串，那时回退到纯 ID 文件名。
    adr_slug = re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-").lower()[:40]
    name = (f"{object_id}-{adr_slug}{suffix}" if kind == "adr" and adr_slug
            else f"{object_id}{suffix}")
    destination = directory / name
    if destination.exists():
        raise AuthoringError(f"目标已存在，不覆盖：{destination.relative_to(repo)}")
    body = skeleton(kind, object_id, manifest_owner(manifest), title, extra)
    if isinstance(body, str):                          # ADR 是 frontmatter + 正文
        content = body
    else:
        content = dump_object(body, "delivery" if kind == "delivery" else "human")
    directory.mkdir(parents=True, exist_ok=True)
    safe_io.create(repo, str(destination.relative_to(repo)), content)
    return {"id": object_id, "path": str(destination.relative_to(repo)),
            "placeholders": content.count(PLACEHOLDER)}


def implementation_revision(repo: Path, references: list[str]) -> str | None:
    return evidence_model.implementation_revision(repo, references)

#: record-evidence 默认的命令时间上限（秒），CLI --timeout 可覆盖。
RECORD_EVIDENCE_TIMEOUT = 3600
#: Evidence.failure_reason：execution 的稳定原因代码，加上“命令通过但验证期间输入变化”。
REASON_INPUTS_CHANGED = "inputs-changed"


def record_evidence(repo: Path, manifest: dict[str, Any], index: dict[str, Any], delivery_id: str,
                    argv: list[str], acceptance: list[str] | None, environment: str | None,
                    method: str, limitations: list[str], inputs: list[str] | None = None,
                    timeout: int = RECORD_EVIDENCE_TIMEOUT) -> dict[str, Any]:
    """执行验证命令并据此生成 Evidence。

    Evidence 必须在验证**实际发生**时产生。四个摘要都从当场的文件内容算出，
    所以不存在手工同步；也因此这个命令不接受"我说它通过了"这种输入。
    """
    delivery_entry = (index.get("deliveries") or {}).get(delivery_id)
    if not delivery_entry:
        raise AuthoringError(f"Delivery 不存在：{delivery_id}")
    delivery = delivery_entry["data"]
    requirement_id = delivery.get("requirement")
    requirement_entry = (index.get("requirements") or {}).get(requirement_id)
    if not requirement_entry:
        raise AuthoringError(f"{delivery_id} 引用的 Requirement 不存在：{requirement_id}")

    valid = [f"{requirement_id}#{item['id']}" for item in requirement_entry["data"].get("acceptance", [])
             if isinstance(item, dict) and item.get("id")]
    covered = acceptance or valid
    unknown = [item for item in covered if item not in valid]
    if unknown:
        raise AuthoringError(f"Acceptance 不存在：{', '.join(unknown)}；可用：{', '.join(valid)}")

    references = (delivery.get("implementation") or {}).get("references") or []
    subject_revision = implementation_revision(repo, references)
    if subject_revision is None:
        raise AuthoringError(
            f"{delivery_id} 的 implementation.references 为空或指向不存在的文件，"
            "无法确定被验证的实现版本。先补齐引用再记录证据。")

    spec_revision = _digest(requirement_entry["path"])
    delivery_before = delivery_entry["path"].read_text(encoding="utf-8")
    paths = set(inputs or []) | {str(requirement_entry["path"].relative_to(repo))}
    paths.update(ref.split("#", 1)[0] for ref in references
                 if not re.match(r"^(PR|MR|commit|build|release|https?)[:/]", ref, re.IGNORECASE))
    input_revisions = {}
    for relative in sorted(paths):
        path = object_store.inside(repo, relative)
        if not path.is_file():
            raise AuthoringError(f"验证输入不存在：{relative}")
        input_revisions[relative] = _digest(path)
    result = execution.run(repo, argv, timeout=timeout)
    duration = result["duration_seconds"]
    stable = all((repo / path).is_file() and _digest(repo / path) == digest
                 for path, digest in input_revisions.items())
    passed = result["status"] == "passed" and stable
    # 区分“跑了但失败”和“没跑成”：超时、无法启动、工具链不匹配都不是测试结论。
    # 命令自身未通过时以命令原因为准；命令通过但输入变了才记 inputs-changed。
    failure_reason = None
    if not passed:
        failure_reason = (result.get("reason") or execution.REASON_COMMAND_FAILED) \
            if result["status"] != "passed" else REASON_INPUTS_CHANGED

    # 取 Requirement 的业务段做 Evidence 的 scope：REQ-ORDER-001 -> EVD-ORDER-001，
    # 而不是把整个 ORDER-001 当 scope 得到 EVD-ORDER-001-001。
    scope = re.sub(r"-\d+$", "", requirement_id.removeprefix("REQ-")) or None
    evidence_id = allocate_id(repo, manifest, "evidence", slug(scope) if scope else None)
    evidence_dir = target_dir(repo, manifest, "evidence")
    artifact_dir = evidence_dir / "artifacts"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifact_dir / f"{evidence_id}.txt"
    artifact_lines = [
        f"command: {' '.join(argv)}",
        f"exit_code: {result['exit_code']}",
        f"duration_seconds: {duration}",
    ]
    if result.get("timeout_seconds") is not None:
        artifact_lines.append(f"timeout_seconds: {result['timeout_seconds']}")
    if failure_reason:
        artifact_lines.append(f"failure_reason: {failure_reason}")
    artifact_lines += [
        f"recorded_at: {datetime.now(timezone.utc).isoformat()}",
        "--- stdout ---",
    ]
    if stdout := result["stdout"].rstrip():
        artifact_lines.append(stdout)
    artifact_lines.append("--- stderr ---")
    if stderr := result["stderr"].rstrip():
        artifact_lines.append(stderr)
    safe_io.create(repo, str(artifact_path.relative_to(repo)), "\n".join(artifact_lines) + "\n")

    evidence = {
        "schema_version": 1, "id": evidence_id, "requirement": requirement_id,
        "acceptance": covered,
        "spec_revision": spec_revision,
        "input_revisions": input_revisions, "inputs_stable": stable, "supersedes": [],
        "subject_revision": subject_revision,
        "method": method, "environment": environment or "local",
        "result": "passed" if passed else "failed",
        **({"failure_reason": failure_reason} if failure_reason else {}),
        "artifact": {"path": str(artifact_path.relative_to(repo)), "digest": _digest(artifact_path)},
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "scope": {"modules": [], "environments": [environment or "local"]},
        "limitations": limitations or [
            f"仅证明 `{' '.join(argv)}` 在 {environment or 'local'} 的执行结果。",
            "不证明生产实例健康或已经发布。",
        ],
    }
    if stable:
        for old_id in delivery.get("verification", {}).get("evidence", []):
            old = index.get("evidence", {}).get(old_id, {}).get("data", {})
            if all(old.get(k) == evidence[k] for k in ("spec_revision", "subject_revision", "method", "environment")) and set(old.get("acceptance", [])) & set(covered):
                evidence["supersedes"].append(old_id)
    evidence_path = evidence_dir / f"{evidence_id}.yaml"
    safe_io.create(repo, str(evidence_path.relative_to(repo)), dump_object(evidence, "generated"))

    # 回写 Delivery：关联新证据，并把实现摘要同步成当场算出的值。
    delivery_path = delivery_entry["path"]
    updated = json.loads(json.dumps(delivery))
    listed = updated.setdefault("verification", {}).setdefault("evidence", [])
    # 已经对不上当前 Spec 或实现的证据，从"当前验证声明"里摘掉。
    # 文件留在磁盘上作为历史，只是不再被当作支持当前结论的依据。
    superseded = []
    for existing_id in list(listed):
        existing = (index.get("evidence") or {}).get(existing_id)
        if not existing:
            continue
        data = existing["data"]
        if data.get("spec_revision") != evidence["spec_revision"] or \
                data.get("subject_revision") != subject_revision:
            listed.remove(existing_id)
            superseded.append(existing_id)
    if evidence_id not in listed:
        listed.append(evidence_id)
    updated.setdefault("implementation", {})["revision"] = subject_revision
    safe_io.replace(repo, str(delivery_path.relative_to(repo)), rewrite_object(delivery_path, updated, "delivery"), delivery_before)

    return {
        "evidence": evidence_id, "result": evidence["result"], "exit_code": result["exit_code"],
        "duration_seconds": duration,
        **({"failure_reason": failure_reason} if failure_reason else {}),
        **({"timeout_seconds": result["timeout_seconds"]} if result.get("timeout_seconds") is not None else {}),
        "written": [str(evidence_path.relative_to(repo)), str(artifact_path.relative_to(repo)),
                    str(delivery_path.relative_to(repo))],
        "covered_acceptance": covered,
        "superseded_evidence": superseded,
        "uncovered_acceptance": [item for item in valid if item not in covered],
        "note": "四个摘要均由本次执行算出；spec_revision 和 subject_revision 记录当时的版本，"
                "事后不得改写——改写等于伪造证据。",
    }
