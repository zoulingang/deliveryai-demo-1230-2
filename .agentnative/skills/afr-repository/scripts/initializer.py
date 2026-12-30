#!/usr/bin/env python3
"""从零创建一个开箱即符合规范的仓库。

与 `fix` 的分工：
- `fix` 面对已有仓库，靠**探测**推断命令、模块和契约，推断不出来的只能留 `[待确认]`。
- `init` 自己创建结构，**知道**每个目录是什么，因此能写出没有占位符的完整 Manifest。

生成的骨架必须让标准命令真的能跑通，否则 `verify` 只是摆设。
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from datetime import date
from pathlib import Path
from typing import Any

import commands_detect
import safe_io

STACKS = ("go", "python", "node")
PROFILES = ("service", "library", "cli", "app")


class InitError(Exception):
    """用户可修复的初始化错误。"""


def slug(name: str) -> str:
    value = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    if not value:
        raise InitError(f"无法从项目名推导出合法标识：{name}")
    return value


def package_name(name: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_") or "app"


def ensure_empty(repo: Path) -> None:
    """只在空目录或仅含 .git 的目录里初始化，绝不覆盖已有内容。"""
    if not repo.exists():
        repo.mkdir(parents=True)
        return
    if not repo.is_dir():
        raise InitError(f"目标不是目录：{repo}")
    leftovers = [item.name for item in repo.iterdir() if item.name != ".git"]
    if leftovers:
        raise InitError(
            f"目标目录非空（{', '.join(sorted(leftovers)[:5])}…）。"
            "init 只在空目录创建；已有仓库请用 fix 渐进接入。")


# --- 各技术栈的最小可运行骨架 ------------------------------------------------

def go_files(name: str, pkg: str) -> dict[str, str]:
    return {
        "go.mod": f"module example.com/{slug(name)}\n\ngo 1.22\n",
        "go.sum": "",                                   # 无外部依赖，空 go.sum 是合法状态
        f"cmd/{slug(name)}/main.go": "\n".join([
            "package main", "", "import (", '\t"fmt"', "", f'\t"example.com/{slug(name)}/internal/{pkg}"',
            ")", "", "func main() {", f'\tfmt.Println({pkg}.Greet("world"))', "}", "",
        ]),
        f"internal/{pkg}/{pkg}.go": "\n".join([
            f"package {pkg}", "", '// Greet 返回问候语。这是占位实现，替换成真实业务即可。',
            "func Greet(who string) string {", '\treturn "hello, " + who', "}", "",
        ]),
        f"internal/{pkg}/{pkg}_test.go": "\n".join([
            f"package {pkg}", "", 'import "testing"', "",
            "func TestGreet(t *testing.T) {", '\tif got := Greet("world"); got != "hello, world" {',
            '\t\tt.Fatalf("Greet() = %q", got)', "\t}", "}", "",
        ]),
        ".gitignore": "/output/\n/dist/\n*.test\n",
    }


def python_files(name: str, pkg: str) -> dict[str, str]:
    return {
        "pyproject.toml": "\n".join([
            "[build-system]", 'requires = ["setuptools>=68"]', 'build-backend = "setuptools.build_meta"',
            "", "[project]", f'name = "{slug(name)}"', 'version = "0.1.0"', 'requires-python = ">=3.10"',
            "dependencies = []", "", "[tool.setuptools.packages.find]", 'where = ["src"]', "",
        ]),
        ".python-version": "3.12\n",
        "requirements.txt": "# 运行期依赖。新增依赖后同步更新本文件，保证验证结果可复现。\n",
        f"src/{pkg}/__init__.py": "",
        f"src/{pkg}/core.py": "\n".join([
            '"""占位实现，替换成真实业务即可。"""', "", "", "def greet(who: str) -> str:",
            '    return f"hello, {who}"', "",
        ]),
        "tests/test_core.py": "\n".join([
            "import sys, unittest", "from pathlib import Path", "",
            'sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))', "",
            f"from {pkg}.core import greet", "", "", "class GreetTests(unittest.TestCase):",
            "    def test_greet(self) -> None:", '        self.assertEqual(greet("world"), "hello, world")', "",
        ]),
        ".gitignore": "__pycache__/\n*.pyc\n.venv/\n/dist/\n",
    }


def node_files(name: str, pkg: str) -> dict[str, str]:
    package = {
        "name": slug(name), "version": "0.1.0", "private": True, "type": "module",
        "main": "src/index.js",
        "engines": {"node": ">=20"},
        "scripts": {
            "test": "node --test",
            "lint": "node --check src/index.js",
            "build": "node --check src/index.js",
        },
    }
    return {
        "package.json": json.dumps(package, ensure_ascii=False, indent=2) + "\n",
        ".nvmrc": "20\n",
        "src/index.js": "\n".join([
            "// 占位实现，替换成真实业务即可。", "export function greet(who) {",
            "  return `hello, ${who}`;", "}", "",
        ]),
        "test/index.test.js": "\n".join([
            'import test from "node:test";', 'import assert from "node:assert";',
            'import { greet } from "../src/index.js";', "",
            'test("greet", () => {', '  assert.strictEqual(greet("world"), "hello, world");', "});", "",
        ]),
        ".gitignore": "node_modules/\n/dist/\n",
    }


#: stack -> (文件生成器, make 目标, 模块声明)
STACK_MAKE = {
    "go": {
        "bootstrap": "go mod download",
        "build": "go build ./...",
        "test": "go test ./...",
        "lint": "go vet ./...",
    },
    "python": {
        "bootstrap": "python3 -m pip install -r requirements.txt",
        "build": "python3 -m compileall -q src",
        "test": "python3 -m unittest discover -s tests",
        "lint": "python3 -m compileall -q src tests",
    },
    "node": {
        "bootstrap": "npm install",
        "build": "npm run build",
        "test": "npm test",
        "lint": "npm run lint",
    },
}


#: init 生成的模块地图；每个模块都登记它，AGENTS.md 的改动路径路由才有资料可指（CHK-NAV-005）。
MODULE_MAP = "docs/architecture/overview.md"


def stack_modules(stack: str, name: str, pkg: str, owner: str) -> list[dict[str, Any]]:
    if stack == "go":
        return [
            {"id": "cmd", "path": f"cmd/{slug(name)}", "responsibility": "进程入口：解析参数、装配依赖、启动服务。",
             "boundaries": ["不承载业务逻辑", "不直接访问外部系统"], "dependencies": [pkg],
             "owner": owner, "owner_resolution": "resolved", "checks": ["lint", "test"], "docs": [MODULE_MAP]},
            {"id": pkg, "path": f"internal/{pkg}", "responsibility": "业务逻辑实现。",
             "boundaries": ["对外行为变化必须同步 Requirement", "不依赖 cmd"], "dependencies": [],
             "owner": owner, "owner_resolution": "resolved", "checks": ["lint", "test"], "docs": [MODULE_MAP]},
        ]
    source = "src" if stack == "python" else "src"
    return [
        {"id": pkg, "path": f"{source}/{pkg}" if stack == "python" else source,
         "responsibility": "业务逻辑实现。",
         "boundaries": ["对外行为变化必须同步 Requirement"], "dependencies": [],
         "owner": owner, "owner_resolution": "resolved", "checks": ["lint", "test"], "docs": [MODULE_MAP]},
        {"id": "tests", "path": "tests" if stack == "python" else "test",
         "responsibility": "自动化测试，是 verify 的事实来源。",
         "boundaries": ["测试不得依赖外部网络", "失败必须以非零退出码反映"], "dependencies": [pkg],
         "owner": owner, "owner_resolution": "resolved", "checks": ["test"], "docs": [MODULE_MAP]},
    ]


def codeowners(stack: str, name: str, pkg: str, owner: str) -> str:
    """按模块生成归属规则。

    CODEOWNERS 是 GitHub / GitLab **机器解析**的文件，用来自动分配审阅者和强制必需审批，
    不能写成 markdown 表格——那样审批强制就失效了。人读的模块表在
    docs/architecture/overview.md，由同一份 Manifest 派生，两者不会漂移。

    规则按"后匹配优先"排列：先兜底，再逐模块覆盖。初始时各模块 Owner 相同，
    但结构在这里，后续按模块换人只改对应行。
    """
    modules = stack_modules(stack, name, pkg, owner)
    width = max([len(f"/{module['path'].strip('/')}/") for module in modules] + [len("/engineering/")]) + 4
    lines = [
        "# 归属规则。Owner 决定谁批准需求语义、接口变更和发布风险。",
        "# 后匹配优先：下面的规则覆盖上面的。",
        "# 人读的模块职责与 Owner 表见 docs/architecture/overview.md。",
        "",
        "# 兜底",
        f"{'*':<{width}}{owner}",
        "",
        "# 核心模块",
    ]
    for module in modules:
        path = f"/{module['path'].strip('/')}/"
        lines.append(f"{path:<{width}}{owner}    # {module['responsibility']}")
    lines += [
        "",
        "# 工程事实：需求语义、规则和决策的改动需要 Owner 批准",
        f"{'/engineering/':<{width}}{owner}",
        f"{'/AGENTS.md':<{width}}{owner}",
        "",
    ]
    return "\n".join(lines)


def makefile(stack: str) -> str:
    targets = STACK_MAKE[stack]
    lines = [
        "# 标准命令入口。本地和 CI 复用同一条路径，底层实现可以改，这些目标名保持不变。",
        ".PHONY: bootstrap build test lint verify",
        "",
        f"bootstrap:\n\t{targets['bootstrap']}",
        "",
        f"build:\n\t{targets['build']}",
        "",
        f"test:\n\t{targets['test']}",
        "",
        f"lint:\n\t{targets['lint']}",
        "",
        "# verify 是交付门槛：只做只读检查，不修改工作区。",
        "verify: lint test",
        "",
    ]
    return "\n".join(lines)


def knowledge_files(name: str) -> dict[str, str]:
    """生成与 ECS 一致的知识目录骨架和八字段 Front Matter。"""
    project = slug(name)
    updated = date.today().isoformat()

    def document(identifier: str, title: str, summary: str, kind: str,
                 tags: list[str], body: str) -> str:
        metadata = [
            "---",
            f"id: {project}.{identifier}",
            f"title: {title}",
            f"summary: {summary}",
            f"type: {kind}",
            "tags: [" + ", ".join(tags) + "]",
            "related_repos: []",
            "status: active",
            f'updated: "{updated}"',
            "---",
            "",
            f"# {title}",
            "",
            body.strip(),
            "",
        ]
        return "\n".join(metadata)

    return {
        "docs/architecture/README.md": document(
            "architecture", "架构入口", "记录系统边界、模块职责、依赖关系和稳定领域知识。",
            "architecture", ["architecture", "modules"],
            "从模块概览开始，按任务补充经过评审的架构事实。\n\n"
            "<!-- agent-ready:begin DOCS-OVERVIEW -->\n"
            "<!-- agent-ready:end DOCS-OVERVIEW -->"),
        "docs/environments/development/repository.md": document(
            "environment.development", "开发与测试环境",
            "记录本地开发、测试环境、联调入口和可复现工具链约束。",
            "guide", ["environment", "development", "testing"],
            "记录初始化命令、依赖服务、联调方式和已知限制；不要提交凭据或个人配置。"),
        "docs/environments/production/README.md": document(
            "environment.production", "生产环境使用要求",
            "记录生产发布、诊断和恢复入口及安全边界。",
            "guide", ["environment", "production", "operations"],
            "生产操作必须通过已批准的平台与 Runbook 执行；本目录不保存生产凭据。"),
        "docs/ops/README.md": document(
            "ops", "诊断与运维入口", "按故障信号和环境定位诊断、恢复与验证资料。",
            "index", ["operations", "diagnostics", "troubleshooting"],
            "Runbook 应写明适用环境、信号来源、停止条件、恢复动作和验证入口。"),
        "docs/plans/README.md": document(
            "plans", "产品与工程规划", "组织年度、季度和阶段规划并关联稳定工程对象。",
            "index", ["planning", "roadmap"], "规划不能替代 Requirement，也不能证明能力已实现或发布。"),
        "docs/templates/technical-design.md": document(
            "technical-design-template", "技术方案设计模板",
            "按背景目标、方案、兼容迁移、观测运维、回滚、测试和评审结论组织技术设计。",
            "template", ["technical-design", "architecture", "testing"],
            "## 背景与目标\n\n[待补充]\n\n## 方案设计\n\n[待补充]\n\n"
            "## 兼容性与迁移\n\n[待补充]\n\n## 可观测性与运维\n\n[待补充]\n\n"
            "## 升级、回滚与恢复\n\n[待补充]\n\n## 测试设计\n\n[待补充]\n\n"
            "## 评审结论\n\n记录参与者、时间、结论和遗留问题。"),
        "docs/workitems/README.md": document(
            "workitems", "仓库工作项", "按 active 和 archive 组织需求、缺陷及完整交付材料。",
            "index", ["workitems", "delivery", "archive"],
            "需求使用 `feat-<id>-<title>/`，缺陷使用 `fix-<id>-<title>/`；发布后完整移动到 archive。"),
        "docs/workitems/archive/README.md": document(
            "workitems.archive", "已归档工作项", "保存已发布工作项的完整历史材料。",
            "index", ["workitems", "archive"], "归档不自动表示 Requirement、验证或发布状态完成。"),
    }


#: 技术栈 -> GitLab CI 默认镜像。和 CHK-ENV-002 钉的工具链版本保持一致。
STACK_IMAGE = {"go": "golang:1.22", "python": "python:3.12", "node": "node:20"}

#: Codebase 通用 jobs 写法已确认可用的内部镜像。未经确认的技术栈不生成占位 CI。
CODEBASE_STACK_IMAGE = {
    "python": "hub.byted.org/base/debian.bookworm.python312:latest",
    "node": "hub.byted.org/compile/toutiao.compile_nodejs.v22_debian12:latest",
}


#: Codebase Go 模板的增量覆盖率默认门禁：有效变更不少于 5 行时新增代码覆盖率不低于 90%。
CODEBASE_DIFF_PERCENT = 90
CODEBASE_DIFF_LINES_MINIMUM = 5


def ci_workflow(name: str, stack: str, forge: str, verify: str = "make verify",
                go_version: str | None = None) -> str:
    """CI 必须复用本地同一入口，否则本地通过不能推断 CI 通过（CHK-CI-002）。"""
    import json
    if any(char in verify for char in "\r\n\0"):
        raise InitError("验证命令包含不允许的换行或 NUL")
    verify = json.dumps(verify, ensure_ascii=False)
    if forge == "codebase":
        if stack != "go" and stack not in CODEBASE_STACK_IMAGE:
            raise InitError(f"Codebase {stack} 栈需要已确认的内网镜像；不生成占位 CI")
        return codebase_pipeline(name, stack, verify, go_version)
    if forge == "gitlab":
        return "\n".join([
            f"# {slug(name)} 的验证流水线。",
            f"# image 换成你们内网镜像即可；版本与工具链基线（{STACK_IMAGE[stack]}）保持一致。",
            f"image: {STACK_IMAGE[stack]}",
            "",
            "stages:",
            "  - verify",
            "",
            "verify:",
            "  stage: verify",
            "  script:",
            "    # 和本地同一条命令，改实现不改入口。",
            f"    - {verify}",
            "",
        ])
    return "\n".join([
        f"name: verify {slug(name)}",
        "",
        "on:",
        "  pull_request:",
        "  push:",
        "",
        "jobs:",
        "  verify:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      # CI 必须复用本地同一入口，否则本地通过不能推断 CI 通过。",
        f"      - run: {verify}",
        "",
    ])


def codebase_pipeline(name: str, stack: str, verify: str, go_version: str | None) -> str:
    """Codebase 流水线。门禁数值只写在这里，AGENTS.md 引用本文件而不复制（CHK-CI-003）。"""
    header = [
        f"# {slug(name)} 的 Codebase 验证流水线。",
        "# 门禁以本文件为准；AGENTS.md 只引用本文件，不复制阈值。",
    ]
    if stack == "go":
        generated = [f"**/{pattern}" for pattern in commands_detect.GENERATED_NAME_PATTERNS
                     if pattern.endswith(".go")]
        return "\n".join([
            *header,
            "template: go",
            f'go_version: "{go_version or STACK_IMAGE["go"].split(":")[1]}"',
            'test_execution_version: "v2"',
            "commands:",
            "  # 和本地同一条命令，改实现不改入口。",
            f"  - {verify}",
            "coverage_config:",
            "  include_files:",
            '    - "**"',
            "  exclude_files:",
            '    - "vendor/**"',
            *(f'    - "{pattern}"' for pattern in generated),
            "  # 增量覆盖率：有效变更不少于 diff_lines_minimum 行时，新增代码覆盖率不得低于 diff_percent。",
            f"  diff_percent: {CODEBASE_DIFF_PERCENT}",
            f"  diff_lines_minimum: {CODEBASE_DIFF_LINES_MINIMUM}",
            "",
        ])
    # 其他栈用通用 jobs 写法，只接受已确认的内部镜像，不猜镜像名。
    image = CODEBASE_STACK_IMAGE.get(stack)
    if not image:
        raise InitError(f"Codebase {stack} 栈需要已确认的内网镜像；不生成占位 CI")
    return "\n".join([
        *header,
        f"name: verify {slug(name)}",
        "trigger:",
        "  change:",
        "    notification:",
        "      when: [success, failure]",
        "jobs:",
        "  verify:",
        "    name: verify",
        f"    # 内部镜像满足 {STACK_IMAGE[stack]} 工具链基线。",
        f"    image: {image}",
        "    steps:",
        "      - name: verify",
        "        commands:",
        f"          - {verify}",
        "",
    ])


def traceability_scopes() -> list[str]:
    """工具维护的追溯对象所在目录。

    Delivery 和 Waiver 不在 `engineering/` 下，改动它们同样要过 verify，
    所以必须单独进 change_scopes。`docs/` 下的 Requirement/Policy/ADR 不在这里：
    那个目录同时放散文，整段纳入会让每次改文档都触发 verify。
    """
    return sorted({f"{commands_detect.object_directory(commands_detect.DEFAULT_OBJECT_SOURCES[kind])}/**"
                   for kind in ("deliveries", "waivers")})


def manifest(stack: str, name: str, pkg: str, owner: str, profile: str, forge: str) -> str:
    """init 知道自己建了什么，因此这份 Manifest 不含任何占位符。"""
    import yaml
    ci_path, _mr_template, evidence_type = commands_detect.FORGE_LAYOUT[forge]
    targets = STACK_MAKE[stack]
    modules = stack_modules(stack, name, pkg, owner)
    contracts = {"go": [], "python": [], "node": []}[stack]
    document = {
        "schema_version": 1,
        "repository": {"id": slug(name), "name": name, "owner": owner,
                       "owner_resolution": "resolved", "profile": profile, "verification_mode": "live"},
        # 布局和 fix 共用 commands_detect.DEFAULT_OBJECT_SOURCES：
        # 两条生成路径给出同一套落点，init 出来的仓库才和 fix 接入的仓库对得上。
        "sources": {
            **{kind: [pattern] for kind, pattern in commands_detect.DEFAULT_OBJECT_SOURCES.items()},
            "evidence": [],
            "contracts": contracts,
        },
        "modules": modules,
        "commands": {
            "bootstrap": {"argv": ["make", "bootstrap"], "required": False, "source": f"Makefile:bootstrap（{targets['bootstrap']}）"},
            "build": {"argv": ["make", "build"], "required": False, "source": "Makefile:build"},
            "test": {"argv": ["make", "test"], "required": False, "source": "Makefile:test"},
            "lint": {"argv": ["make", "lint"], "required": False, "source": "Makefile:lint"},
            "verify": {"argv": ["make", "verify"], "required": True, "source": "Makefile:verify"},
            "security-check": {"argv": [], "required": False, "source": "unresolved: 尚未选定扫描工具"},
            "release-check": {"argv": [], "required": False, "source": "unresolved: 尚未接入发布系统"},
        },
        "change_scopes": [
            {"paths": [f"{module['path'].rstrip('/')}/**"], "checks": ["lint", "test"], "risk": "R2"}
            for module in modules
        ] + [{"paths": ["engineering/**", *traceability_scopes(), "AGENTS.md"],
              "checks": ["verify"], "risk": "R1"}],
        "external_systems": {
            "evidence": [{"type": evidence_type, "configuration": ci_path,
                          "artifact_resolution": "unresolved"}],
            "release": [],
        },
    }
    return yaml.safe_dump(document, allow_unicode=True, sort_keys=False, width=100)


def base_files(stack: str, name: str, pkg: str, owner: str, profile: str, forge: str) -> dict[str, str]:
    builder = {"go": go_files, "python": python_files, "node": node_files}[stack]
    files = dict(builder(name, pkg))
    files.update(knowledge_files(name))
    ci_path, _mr_template, _evidence_type = commands_detect.FORGE_LAYOUT[forge]
    files["Makefile"] = makefile(stack)
    files[ci_path] = ci_workflow(name, stack, forge)
    # CODEOWNERS 放仓库根：GitHub 和 GitLab 都从这里读，不用分平台。
    files["CODEOWNERS"] = codeowners(stack, name, pkg, owner)
    files["engineering/manifest.yaml"] = manifest(stack, name, pkg, owner, profile, forge)
    return files


def write_files(repo: Path, files: dict[str, str]) -> list[str]:
    written: list[str] = []
    for relative, content in sorted(files.items()):
        destination = repo / relative
        try:
            destination.parent.resolve().relative_to(repo.resolve())
        except ValueError as error:
            raise InitError(f"拒绝写入仓库外路径：{relative}") from error
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            continue                                   # 排他创建：任何情况下不覆盖
        safe_io.create(repo, relative, content)
        written.append(relative)
    return written


def git_init(repo: Path) -> bool:
    if (repo / ".git").exists():
        return False
    try:
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True, timeout=30)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False
    return True


def node_lockfile(repo: Path) -> bool:
    """生成 package-lock.json。无依赖时是纯本地操作，不需要网络。"""
    if (repo / "package-lock.json").is_file():
        return False
    try:
        result = subprocess.run(["npm", "install", "--package-lock-only", "--no-audit", "--no-fund"],
                                cwd=repo, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and (repo / "package-lock.json").is_file()


def initialize(repo: Path, name: str, stack: str, owner: str, profile: str,
               forge: str | None = None) -> dict[str, Any]:
    if stack not in STACKS:
        raise InitError(f"不支持的技术栈：{stack}；可选 {', '.join(STACKS)}")
    if profile not in PROFILES:
        raise InitError(f"不支持的 profile：{profile}；可选 {', '.join(PROFILES)}")
    if forge is not None and forge not in commands_detect.FORGES:
        raise InitError(f"不支持的 forge：{forge}；可选 {', '.join(commands_detect.FORGES)}")
    if forge == "codebase" and stack != "go" and stack not in CODEBASE_STACK_IMAGE:
        raise InitError(f"Codebase {stack} 栈需要已确认的内网镜像；不生成占位 CI")
    if not owner or owner.strip() in {"", "unresolved"}:
        raise InitError("必须用 --owner 指定可解析的 Owner；工具不能替你决定谁负责。")
    ensure_empty(repo)
    # 没显式指定就从仓库事实和 origin 推断；空目录通常两者都没有，此时落到 DEFAULT_FORGE。
    resolved_forge = forge or commands_detect.detect_forge(repo)
    if resolved_forge == "codebase" and stack != "go" and stack not in CODEBASE_STACK_IMAGE:
        raise InitError(f"Codebase {stack} 栈需要已确认的内网镜像；不生成占位 CI")
    pkg = package_name(name)
    created_git = git_init(repo)
    written = write_files(repo, base_files(stack, name, pkg, owner, profile, resolved_forge))
    lock = node_lockfile(repo) if stack == "node" else False
    if lock:
        written.append("package-lock.json")
    return {"stack": stack, "profile": profile, "owner": owner, "package": pkg, "forge": resolved_forge,
            "git_initialized": created_git, "created": sorted(written)}
