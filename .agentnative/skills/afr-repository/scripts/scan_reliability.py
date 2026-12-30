"""只读检查基础扫描结果的可发布性，不检测业务代码、不修改评分或 Evidence。"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Callable

import jsonschema
import yaml

import agent_ready
import candidate_evidence

REVISION = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
STATUSES = ["passed", "failed", "todo", "skipped", "unknown", "not_applicable"]
ITEM_SCHEMA = {
    "type": "object", "required": ["id", "level", "status", "paths", "detail"],
    "properties": {
        "id": {"type": "string", "minLength": 1},
        "level": {"type": "string", "minLength": 1},
        "status": {"enum": STATUSES},
        "paths": {"type": "array", "items": {"type": "string"}},
        "detail": {"type": "object"},
        "participates": {"type": "boolean"},
        "observation": {"type": "string"},
    },
}
PARENT_SCHEMA = {
    **ITEM_SCHEMA,
    "required": [*ITEM_SCHEMA["required"], "criteria", "required", "stage", "dimension"],
    "properties": {
        **ITEM_SCHEMA["properties"],
        "required": {"type": "boolean"},
        "stage": {"type": "string"},
        "dimension": {"type": "string"},
        "criteria": {"type": "array", "items": ITEM_SCHEMA},
    },
}
INPUT_SCHEMA = {
    "type": "object",
    "required": ["kind", "schema_version", "kit_version", "repo", "revision", "checklist",
                 "verification_execution", "mode", "achieved_level", "levels", "maturity"],
    "properties": {
        "kind": {"const": "readiness-report"},
        "schema_version": {"const": 1},
        "kit_version": {"type": "string", "minLength": 1},
        "repo": {"type": "string", "minLength": 1},
        "revision": {"type": "string"},
        "mode": {"enum": ["fast", "standard", "deep"]},
        "verification_execution": {"enum": ["not_run", "passed", "failed"]},
        "achieved_level": {"type": "string"},
        "checklist": {
            "type": "object", "required": ["resolution"],
            "properties": {
                "resolution": {
                    "type": "object", "required": ["catalog"],
                    "properties": {"catalog": {"type": "object"}, "profile": {"type": ["object", "null"]}},
                },
            },
        },
        "levels": {
            "type": "array", "minItems": 1,
            "items": {"type": "object", "required": ["id", "met", "awarded"],
                      "properties": {"id": {"type": "string"}, "met": {"type": "boolean"},
                                     "awarded": {"type": "boolean"}}},
        },
        "maturity": {
            "type": "object", "required": ["checks"],
            "properties": {"checks": {"type": "array", "minItems": 1, "items": PARENT_SCHEMA}},
        },
    },
}
DETECTORS: dict[str, Callable] = {}


def detector(name: str):
    def register(function):
        DETECTORS[name] = function
        return function
    return register


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_json(path: Path) -> tuple[Any, str]:
    raw = path.read_bytes()
    return json.loads(raw), digest(raw)


def shape_valid(payload: Any) -> bool:
    return jsonschema.Draft202012Validator(INPUT_SCHEMA).is_valid(payload)


def catalog_record(payload: dict) -> dict:
    checklist = payload.get("checklist", {})
    resolution = checklist.get("resolution", {})
    record = resolution.get("catalog", {}) if isinstance(resolution, dict) else {}
    return record if isinstance(record, dict) else {}


def items(payload: dict):
    for parent in payload["maturity"]["checks"]:
        for criterion in parent["criteria"]:
            yield parent, criterion, f"{parent['id']}-{criterion['id']}"


def has_gap(value: Any) -> bool:
    """只识别已知结构化的读取/解析缺口；不把普通验证错误当作工具异常。"""
    if isinstance(value, list):
        return any(has_gap(item) for item in value)
    if not isinstance(value, dict):
        return False
    if any(value.get(key) for key in (
            "documentation_issues", "source_errors", "limits", "unchecked", "unknown")):
        return True
    submodules = value.get("submodules", [])
    if isinstance(submodules, list) and any(
            isinstance(item, dict) and item.get("status") not in (None, "checked_out")
            for item in submodules):
        return True
    return any(has_gap(item) for item in value.values())


def has_source(detail: dict) -> bool:
    # 配置的来源只是声明，不能当成已经读取到的证据。
    return any(detail.get(key) for key in (
        "source", "sources", "entrypoints", "evidence", "documents", "contracts"))


@dataclass
class Context:
    payload: Any
    root: Path
    snapshot_hash: str
    baseline: Any = None
    previous: Any = None
    previous_hash: str | None = None
    previous_baseline: Any = None
    previous_requested: bool = False
    markdown: str | None = None
    renderer: Callable | None = None
    findings: list[dict] = field(default_factory=list)
    catalog: dict | None = None
    valid: bool = False
    complete: bool = False
    rule: str = ""
    coverage: dict = field(default_factory=dict)
    comparison: dict = field(default_factory=lambda: {"status": "not_requested", "changes": []})
    repo: Path | None = None
    candidate_settings: dict = field(default_factory=dict)
    reconciliation: dict = field(default_factory=lambda: {
        "status": "not_checked", "candidates": [], "conflicts": [], "limits": []})

    def add(self, code: str, severity: str, reason: str, parent: dict | None = None,
            criterion_id: str | None = None, paths: list[str] | None = None):
        self.findings.append({
            "rule_id": self.rule, "code": code, "severity": severity, "reason": reason,
            "parent_id": parent["id"] if parent else None,
            "criterion_id": criterion_id,
            "level": parent["level"] if parent else None,
            "required": parent.get("required", False) if parent else False,
            "paths": list(dict.fromkeys(paths or [])),
        })


@detector("structure")
def structure(ctx: Context):
    if not shape_valid(ctx.payload):
        ctx.add("invalid_snapshot", "incomplete", "快照字段缺失、类型错误或状态非法，不能检查结果。")
        return
    ctx.valid = True
    parents = ctx.payload["maturity"]["checks"]
    for name, ids in (
            ("parent", [parent["id"] for parent in parents]),
            ("criterion", [key for _, _, key in items(ctx.payload)]),
            ("level", [level["id"] for level in ctx.payload["levels"]])):
        if len(ids) != len(set(ids)):
            ctx.add(f"duplicate_{name}", "incomplete", "快照存在重复 ID。")
    for parent, criterion, key in items(ctx.payload):
        if criterion["level"] != parent["level"]:
            ctx.add("invalid_parent_relation", "incomplete", "细则等级与所属父项不一致。", parent, key)
        if criterion["status"] in ("todo", "skipped", "unknown", "not_applicable") and criterion.get(
                "participates") is True:
            ctx.add("invalid_participation", "incomplete", "未得出通过或失败结论的细则被声明参与评分。",
                    parent, key)


@detector("provenance")
def provenance(ctx: Context):
    payload = ctx.payload
    if not REVISION.fullmatch(payload["revision"]):
        ctx.add("missing_subject_revision", "incomplete", "没有有效的业务提交 SHA。")
    if "ai_review" in payload or any("ai_review" in c["detail"] for _, c, _ in items(payload)):
        ctx.add("ai_review_present", "review", "含宿主 AI 静态判断，需复核引文与结论。重算分数不验证语义。")
    record = catalog_record(payload)
    assessment = record.get("assessment", {})
    if not isinstance(assessment, dict) or assessment.get("id") != "base":
        ctx.add("unsupported_assessment", "incomplete", "首版检查器仅支持带基础清单来源的 scan --base 快照。")
        return
    path = ctx.root / "checklist/agent-base-v0.1.yaml"
    if record.get("sha256") != digest(path.read_bytes()):
        ctx.add("catalog_version_unavailable", "review",
                "快照清单摘要与当前检查器不同；无法用当前清单证明历史扫描完整性及评分一致性。")
        return
    if record.get("path") != "checklist/agent-base-v0.1.yaml":
        ctx.add("invalid_catalog_source", "incomplete", "清单路径与基础清单不一致。")
        return
    ctx.catalog = agent_ready.load_catalog(ctx.root, "base")
    if payload["checklist"].get("id") != ctx.catalog["checklist_id"] or payload["checklist"].get(
            "version") != ctx.catalog["version"] or assessment != ctx.catalog["assessment"]:
        ctx.add("invalid_catalog_metadata", "incomplete", "快照中的清单 ID、版本或方案标识与对应清单不一致。")
    profile = payload["checklist"].get("resolution", {}).get("profile")
    if profile:
        ctx.add("profile_not_verified", "review",
                "快照声明业务 profile，但首版不读取实时业务仓库，不能证明该配置版本与扫描一致。")
    if not isinstance(ctx.baseline, dict):
        ctx.add("missing_tool_baseline", "review", "未提供工具基线；kit_version 不能代替工具提交 SHA。")
        return
    if not isinstance(ctx.baseline.get("tool_revision"), str) or not REVISION.fullmatch(
            ctx.baseline["tool_revision"]):
        ctx.add("missing_tool_revision", "review", "基线未记录有效工具提交 SHA。")
    if ctx.baseline.get("revision") != payload["revision"]:
        ctx.add("subject_baseline_mismatch", "incomplete", "基线的业务 SHA 与快照不一致。")
    if ctx.baseline.get("original_result_sha256") != ctx.snapshot_hash:
        ctx.add("snapshot_baseline_mismatch", "incomplete", "基线的扫描摘要与输入快照字节不一致。")
    if ctx.baseline.get("verification_execution") != payload["verification_execution"]:
        ctx.add("execution_baseline_mismatch", "incomplete", "基线与快照的执行范围不一致。")


@detector("coverage")
def coverage(ctx: Context):
    if ctx.catalog is None:
        return
    definitions = {parent["id"]: parent for parent in ctx.catalog["checks"]}
    actual = {parent["id"]: parent for parent in ctx.payload["maturity"]["checks"]}
    expected_ids = {f"{parent['id']}-{criterion['id']}"
                    for parent in definitions.values() for criterion in parent["criteria"]}
    actual_ids = {key for _, _, key in items(ctx.payload)}
    if set(actual) != set(definitions) or actual_ids != expected_ids:
        ctx.add("catalog_items_mismatch", "incomplete", "父项或细则与对应清单不一致，有遗漏或多出。")
    ctx.coverage.update(expected_parents=len(definitions), expected_criteria=len(expected_ids),
                        observed_parents=len(actual), observed_criteria=len(actual_ids),
                        missing_ids=sorted(set(definitions) - set(actual) | expected_ids - actual_ids),
                        extra_ids=sorted(set(actual) - set(definitions) | actual_ids - expected_ids))
    for parent in actual.values():
        definition = definitions.get(parent["id"])
        if definition and any(parent[field] != definition[field]
                              for field in ("level", "required", "stage", "dimension")):
            ctx.add("catalog_semantics_mismatch", "incomplete", "父项等级、必过属性或维度与清单不一致。", parent)
    ctx.complete = not any(item["severity"] == "incomplete" for item in ctx.findings)


@detector("uncertainty")
def uncertainty(ctx: Context):
    definitions = {parent["id"]: parent for parent in (ctx.catalog or {}).get("checks", [])}
    counts = Counter()
    for parent, criterion, key in items(ctx.payload):
        detail = criterion["detail"]
        definition = next((item for item in definitions.get(parent["id"], {}).get("criteria", [])
                           if item["id"] == criterion["id"]), {})
        status = criterion["status"]
        gap = has_gap(detail)
        # 老 detector 的有界范围仍可能只记录在 observation，不把它当成完整扫描。
        gap = gap or bool(re.search(r"(?<!未)(?<!没有)达到上限\s*[1-9]\d*|其余未扫描",
                                    criterion.get("observation", "")))
        exception = "检查执行异常" in criterion.get("observation", "")
        if exception or gap:
            counts["execution_exception" if exception else "scope_gap"] += 1
            ctx.add("execution_exception" if exception else "scope_gap", "review",
                    "存在检测执行异常。" if exception else "存在来源读取、解析或模块检出范围缺口。",
                    parent, key, criterion["paths"])
            if status == "failed":
                ctx.add("failure_with_unresolved_scope", "review",
                        "失败结论同时存在未解决的检测缺口，须核对是否被误判为缺失。", parent, key)
        if status == "skipped" and detail.get("configured_skip") is True:
            counts["configured_skip"] += 1
        elif status == "todo" and definition.get("todo_reason") and detail.get("detector") == "deferred":
            counts["planned_deferred"] += 1
        elif status in ("todo", "unknown", "not_applicable", "skipped"):
            counts["unresolved"] += 1
            ctx.add("unresolved_criterion", "review", "细则未得出结论，且未被证明是清单暂缓或配置跳过。",
                    parent, key, criterion["paths"])
        elif status in ("passed", "failed"):
            if criterion.get("participates", True) and not parent["detail"].get("configured_skip"):
                counts["participating"] += 1
            else:
                counts["excluded_conclusive"] += 1
                ctx.add("excluded_conclusive_criterion", "review",
                        "已得出结论的细则被排除评分，需要核对排除原因。", parent, key)
    ctx.coverage["criteria_counts"] = dict(counts)


@detector("evidence")
def evidence(ctx: Context):
    for parent, criterion, key in items(ctx.payload):
        if criterion["status"] == "passed" and not (
                any(path.strip() for path in criterion["paths"]) or has_source(criterion["detail"])):
            ctx.add("passed_without_source", "review",
                    "通过项缺少可定位的文件、命令或平台来源，须复核判定依据。", parent, key)
        if criterion["status"] == "failed" and parent["required"]:
            ctx.add("required_failure_review", "review",
                    "必过失败项需要定向核对真实入口或证据；检查器不改写失败结论。",
                    parent, key, criterion["paths"])


@detector("scoring")
def scoring(ctx: Context):
    if not ctx.complete:
        return
    computed = agent_ready.grade(ctx.payload["maturity"]["checks"], ctx.catalog, ctx.payload["mode"])
    actual = {item["id"]: item for item in ctx.payload["levels"]}
    expected = {item["id"]: item for item in computed["levels"]}
    if set(actual) != set(expected):
        ctx.add("score_levels_mismatch", "incomplete", "评分等级集合与清单不一致。")
    for level_id in actual.keys() & expected.keys():
        for field_name in ("passed", "total", "pass_rate", "met", "awarded", "blocking", "required_blocking",
                           "threshold", "defined", "required", "blocked_by_previous"):
            if field_name not in expected[level_id]:
                continue
            wanted, observed = expected[level_id][field_name], actual[level_id].get(field_name)
            equal = (type(observed) in (int, float) and math.isfinite(observed)
                     and math.isclose(wanted, observed, abs_tol=1e-12)
                     if field_name in ("pass_rate", "threshold")
                     else type(wanted) is type(observed) and wanted == observed)
            if not equal:
                ctx.add("score_inconsistent", "incomplete",
                        f"{level_id} 的 {field_name} 与细则计算不一致。")
    if computed["achieved_level"] != ctx.payload["achieved_level"]:
        ctx.add("achieved_level_inconsistent", "incomplete", "已达标等级与连续进阶计算不一致。")


@detector("comparison")
def comparison(ctx: Context):
    if ctx.previous is None and not ctx.previous_requested:
        return
    if not shape_valid(ctx.previous):
        ctx.add("invalid_previous_snapshot", "incomplete", "对比快照结构无效。")
        ctx.comparison["status"] = "invalid"
        return
    if ctx.previous["revision"] != ctx.payload["revision"]:
        ctx.comparison["status"] = "not_comparable"
        ctx.add("different_subject_revision", "info", "业务 SHA 不同，不推断变化来自工具升级。")
        return
    if ctx.previous.get("ai_review") != ctx.payload.get("ai_review"):
        ctx.comparison["status"] = "not_comparable"
        ctx.add("different_ai_review", "review", "AI 审查输入或采用范围不同，不能归因于工具升级。")
        return
    old_record, new_record = catalog_record(ctx.previous), catalog_record(ctx.payload)
    old_profile = ctx.previous["checklist"].get("resolution", {}).get("profile")
    new_profile = ctx.payload["checklist"].get("resolution", {}).get("profile")
    if old_record != new_record or old_profile != new_profile:
        ctx.comparison["status"] = "not_comparable"
        ctx.add("different_assessment_config", "review", "清单或 profile 不同，不能作为同口径工具升级对比。")
        return
    if not isinstance(ctx.previous_baseline, dict) or ctx.previous_baseline.get(
            "original_result_sha256") != ctx.previous_hash or ctx.previous_baseline.get(
                "revision") != ctx.previous["revision"]:
        ctx.add("previous_baseline_unverified", "review", "对比快照未绑定有效的历史基线及字节摘要。")
    elif not isinstance(ctx.baseline, dict) or not ctx.baseline.get("repository") or ctx.baseline.get(
            "repository") != ctx.previous_baseline.get("repository"):
        ctx.comparison["status"] = "not_comparable"
        ctx.add("different_repository", "review", "无法确认前后快照属于同一仓库。")
        return
    before = {key: criterion for _, criterion, key in items(ctx.previous)}
    after = {key: criterion for _, criterion, key in items(ctx.payload)}
    if set(before) != set(after) or len(before) != sum(1 for _ in items(ctx.previous)):
        ctx.comparison["status"] = "not_comparable"
        ctx.add("different_comparison_items", "review", "前后细则集合不同或存在重复，不能逐条对比。")
        return
    changes = []
    for key in sorted(before):
        old, new = before[key], after[key]
        if old["status"] != new["status"] or old.get("participates", True) != new.get("participates", True):
            changes.append({"criterion_id": key, "before": old["status"], "after": new["status"],
                            "participates_before": old.get("participates", True),
                            "participates_after": new.get("participates", True)})
    ctx.comparison = {"status": "compared", "changes": changes,
                      "previous_sha256": ctx.previous_hash}
    if changes:
        ctx.add("criterion_changes_review", "review", "同一业务版本的细则状态或评分参与范围变化，需逐条解释。")
    old_scores = {item["id"]: (item.get("passed"), item.get("total")) for item in ctx.previous["levels"]}
    new_scores = {item["id"]: (item.get("passed"), item.get("total")) for item in ctx.payload["levels"]}
    ctx.comparison["scores_changed"] = old_scores != new_scores
    if old_scores != new_scores:
        ctx.add("score_changes_review", "review", "同一业务版本的得分或分母变化，需要结合细则变化复核。")


@detector("presentation")
def presentation(ctx: Context):
    if ctx.markdown is None:
        return
    if not ctx.complete or ctx.catalog is None:
        ctx.add("report_not_verified", "review", "快照完整性或清单版本未确认，无法核验报告正文。")
        return
    expected = ctx.renderer(ctx.payload)
    # 报告顶部可以补工具、仓库名、历史快照说明；固定三章及正文必须来自原生渲染。
    def sections(text):
        return re.split(r"^## ", text, maxsplit=1, flags=re.M)[1:]
    if not sections(ctx.markdown) or sections(ctx.markdown) != sections(expected):
        ctx.add("report_snapshot_mismatch", "incomplete", "Markdown 三章正文与快照原生渲染结果不一致。")
    heading = re.search(r"^> AFR 基础检测｜已达标等级：(.+)｜当前检测等级：(.+)$", expected, re.M)
    if heading and heading.group(0) not in ctx.markdown.splitlines():
        ctx.add("report_level_mismatch", "incomplete", "Markdown 顶部已达标等级或当前检测等级与快照不一致。")


@detector("candidates")
def candidates(ctx: Context):
    repo = ctx.repo
    if repo is None:
        recorded = Path(ctx.payload["repo"])
        if recorded.is_absolute() and recorded.is_dir():
            repo = recorded
    if repo is None:
        ctx.reconciliation["reason"] = "repository_not_provided"
        return
    if not REVISION.fullmatch(ctx.payload["revision"]):
        ctx.reconciliation["reason"] = "invalid_subject_revision"
        return
    ctx.reconciliation = candidate_evidence.discover(
        Path(repo).expanduser(), ctx.payload["revision"], ctx.candidate_settings)
    if ctx.reconciliation["limits"]:
        ctx.add("candidate_scope_gap", "review",
                "候选证据的版本读取、解析或范围存在缺口，未使用当前工作区替代扫描版本。")
    definitions = {parent["id"]: parent for parent in ctx.payload["maturity"]["checks"]}
    for mapping in ctx.candidate_settings["mappings"]:
        parent = definitions.get(mapping["parent"])
        if parent is None:
            continue
        for criterion in parent["criteria"]:
            operations = mapping["criteria"].get(criterion["id"], [])
            matched = [item for item in ctx.reconciliation["candidates"]
                       if item["operation"] in operations]
            key = f"{parent['id']}-{criterion['id']}"
            skipped = criterion["status"] == "skipped" and criterion["detail"].get("configured_skip")
            state = ("configured_skip" if skipped else
                     "supported" if criterion["status"] == "passed" and matched else
                     "conflict" if matched and criterion["status"] in
                     ctx.candidate_settings["conflict_statuses"] else "no_candidate")
            record = {"criterion_id": key, "result_status": criterion["status"], "state": state,
                      "candidate_ids": [item["id"] for item in matched]}
            ctx.reconciliation.setdefault("results", []).append(record)
            if state == "conflict":
                ctx.reconciliation["conflicts"].append(record)
                ctx.add("candidate_result_conflict", "review",
                        "指定业务版本存在相关候选入口，检测结果未通过；需复核检测器或入口语义，候选不直接改分。",
                        parent, key, [item["source"] for item in matched] +
                        [item["definition"] for item in matched])


def check_result(payload: Any, root: Path, snapshot_hash: str, **kwargs) -> dict:
    ctx = Context(payload, root, snapshot_hash, **kwargs)
    rules_path = root / "checklist/scan-reliability-v0.1.yaml"
    raw = rules_path.read_bytes()
    rules = yaml.safe_load(raw)
    ctx.candidate_settings = rules["candidate_evidence"]
    ids = [rule["id"] for rule in rules["rules"]]
    if len(ids) != len(set(ids)) or any(rule["detector"] not in DETECTORS for rule in rules["rules"]):
        raise ValueError("可靠性目录包含重复 ID 或未注册 detector。")
    checks = []
    for rule in rules["rules"]:
        ctx.rule = rule["id"]
        start = len(ctx.findings)
        available = rule["detector"] == "structure" or ctx.valid
        if available:
            DETECTORS[rule["detector"]](ctx)
        unavailable = (
            not available or rule["detector"] == "coverage" and ctx.catalog is None
            or rule["detector"] == "scoring" and not ctx.complete
            or rule["detector"] == "comparison" and ctx.previous is None and not ctx.previous_requested
            or rule["detector"] == "presentation" and ctx.markdown is None
            or rule["detector"] == "candidates" and ctx.reconciliation["status"] == "not_checked"
        )
        findings = ctx.findings[start:]
        state = ("incomplete" if any(item["severity"] == "incomplete" for item in findings)
                 else "needs_review" if any(item["severity"] == "review" for item in findings)
                 else "not_checked" if unavailable else "passed")
        checks.append({"id": rule["id"], "status": state, "finding_codes": [item["code"] for item in findings]})
    severities = Counter(item["severity"] for item in ctx.findings)
    status = "incomplete" if severities["incomplete"] else "needs_review" if severities["review"] else "publishable"
    return {
        "schema_version": 1, "kind": "scan-reliability-report", "status": status,
        "snapshot_sha256": snapshot_hash,
        "subject_revision": (payload.get("revision") if isinstance(payload, dict)
                             and isinstance(payload.get("revision"), str) else None),
        "tool_revision": (ctx.baseline.get("tool_revision") if isinstance(ctx.baseline, dict)
                          and isinstance(ctx.baseline.get("tool_revision"), str) else None),
        "rules": {"path": "checklist/scan-reliability-v0.1.yaml", "sha256": digest(raw),
                  "version": rules["version"], "ids": ids},
        "checks": checks, "findings": ctx.findings, "summary": dict(severities),
        "coverage": ctx.coverage, "comparison": ctx.comparison,
        "reconciliation": ctx.reconciliation,
        "limitations": [
            "首版仅核验基础扫描；不执行 detector、业务命令或远程调用，不修改原快照、得分或 Evidence。",
            "来源检查仅确认快照记录了定位信息，不证明文件内容正确、命令执行成功或平台事实仍有效。",
            "工具 SHA 与基线摘要是输入绑定声明，不是签名认证；相同清单不证明检测器实现无误。",
            "publishable 只表示本检查范围内未发现阻碍发布的问题，不保证没有漏检或误检。",
            "候选仅覆盖指定 Git 版本的文档 Go 命令、脚本和简单 Makefile；无候选不证明入口不存在，未提供仓库时不对账。",
            "清单版本不匹配、业务 profile 或缺少工具基线时需复核，不用当前仓库猜测历史事实。",
        ],
    }


def run(root: Path, input_path: str, baseline_path: str | None = None,
        previous_path: str | None = None, previous_baseline_path: str | None = None,
        report_path: str | None = None, renderer: Callable | None = None,
        repo: Path | None = None) -> dict:
    raw = Path(input_path).read_bytes()
    snapshot_hash = digest(raw)
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = None
    baseline = read_json(Path(baseline_path))[0] if baseline_path else None
    previous, previous_hash = read_json(Path(previous_path)) if previous_path else (None, None)
    previous_baseline = read_json(Path(previous_baseline_path))[0] if previous_baseline_path else None
    markdown = Path(report_path).read_text(encoding="utf-8") if report_path else None
    if previous_baseline_path and not previous_path:
        raise ValueError("--previous-baseline 必须与 --previous 一起使用。")
    return check_result(payload, root, snapshot_hash, baseline=baseline, previous=previous,
                        previous_hash=previous_hash, previous_baseline=previous_baseline,
                        previous_requested=bool(previous_path), markdown=markdown, renderer=renderer,
                        repo=repo)


def render_markdown(payload: dict) -> str:
    labels = {"publishable": "可发布", "needs_review": "需复核", "incomplete": "检测不完整"}
    lines = ["# 扫描结果可靠性检查", "", f"结论：{labels[payload['status']]}", "",
             f"输入快照 SHA256：`{payload['snapshot_sha256']}`", ""]
    for finding in payload["findings"]:
        identity = finding["criterion_id"] or finding["parent_id"] or "整体"
        lines.append(f"- {finding['severity']} · {finding['code']} · {identity}：{finding['reason']}")
    reconciliation = payload["reconciliation"]
    lines += ["", f"候选对账：{reconciliation['status']}；"
              f"{len(reconciliation['candidates'])} 条候选，{len(reconciliation['conflicts'])} 项冲突。"]
    for item in reconciliation["candidates"]:
        lines.append(f"- {item['id']} · {item['operation']} · "
                     f"{item['source']}:{item['line']} → {item['definition']}:{item['definition_line']}")
    if reconciliation.get("reason"):
        lines.append(f"- 未对账原因：{reconciliation['reason']}")
    for limit in reconciliation["limits"]:
        lines.append(f"- 范围缺口：{limit}")
    lines += ["", "限制：", "", *[f"- {item}" for item in payload["limitations"]]]
    return "\n".join(lines) + "\n"
