"""Read-only, bounded CI -> make/script evidence for API checks.

Protocol and tool semantics come from the selected catalog. This is deliberately
not a shell interpreter: dynamic commands and unsupported wrappers stay unknown.
"""
from __future__ import annotations

import re
import shlex
import ast
from pathlib import Path
from typing import Any

import yaml
import commands_detect


def validate_policy(policy: Any) -> None:
    """Reject invalid internal rule data before evaluating repository facts."""
    if not isinstance(policy, dict):
        raise ValueError("api_detection 必须是对象")
    for key in ("operation_tokens", "check_operations", "output_options"):
        value = policy.get(key)
        if not isinstance(value, list) or not value or not all(isinstance(x, str) and x for x in value):
            raise ValueError(f"api_detection.{key} 必须是非空字符串数组")
    protocols = policy.get("protocols")
    if not isinstance(protocols, dict) or not protocols:
        raise ValueError("api_detection.protocols 必须是非空对象")
    patterns = [*policy["check_operations"]]
    for protocol in protocols.values():
        if not isinstance(protocol, dict) or not isinstance(protocol.get("paths"), list) or not protocol["paths"]:
            raise ValueError("协议必须声明 paths")
        if not all(isinstance(x, str) and x for x in protocol["paths"]):
            raise ValueError("协议 paths 必须是字符串数组")
    tools = policy.get("tools")
    if not isinstance(tools, list) or not tools:
        raise ValueError("api_detection.tools 必须是非空数组")
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("checks"), list):
            raise ValueError("工具必须声明 checks")
        patterns.extend([tool.get("command"), *tool["checks"]])
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("工具及检查模式必须为非空字符串")
        try:
            re.compile(pattern)
        except re.error as error:
            raise ValueError(f"API 检测模式非法：{error}") from error
    validators = policy.get("python_validators", [])
    if not isinstance(validators, list) or not all(isinstance(name, str) and name.isidentifier() for name in validators):
        raise ValueError("api_detection.python_validators 必须为 Python 标识符数组")


class APITrace:
    def __init__(self, repo: Path, files: list[str], policy: dict[str, Any]):
        self.repo = repo
        self.files = set(files)
        self.policy = policy
        self.sources: set[str] = set()
        self.unknown: list[str] = []
        self.groups: list[list[dict[str, Any]]] = []
        self.cache: dict[str, str] = {}
        self.max_depth = 6
        self.max_files = 64
        self.max_commands = 512
        self.commands = 0

    def read(self, relative: str) -> str | None:
        if relative in self.cache:
            return self.cache[relative]
        safe = commands_detect.local_file(self.repo, relative)
        if relative not in self.files or safe is None:
            self.unknown.append(f"无法读取仓库内已跟踪入口：{relative}")
            return None
        if len(self.cache) >= self.max_files or safe.stat().st_size > 262144:
            self.unknown.append(f"入口超过静态读取上限：{relative}")
            return None
        try:
            text = safe.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            self.unknown.append(f"入口无法按 UTF-8 读取：{relative}")
            return None
        self.cache[relative] = text
        self.sources.add(relative)
        return text

    @staticmethod
    def segments(text: str) -> list[list[str]]:
        result = []
        # Fold explicit continuations, never evaluate shell substitutions.
        for line in text.replace("\\\n", " ").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                lexer = shlex.shlex(line.strip().lstrip("@"), posix=True, punctuation_chars=";&|()")
                lexer.whitespace_split = True
                lexer.commenters = "#"
                tokens = list(lexer)
            except ValueError:
                result.append(["$unparsed"])
                continue
            if "|" in tokens:
                result.append(["$pipeline"])
                continue
            current: list[str] = []
            for index, token in enumerate(tokens):
                if token in ("&&", ";", "|", "(", ")", "||"):
                    if current:
                        result.append(current)
                    # A check behind || is not an unconditional enforcing check.
                    current = []
                    if token == "||":
                        tail = tokens[index + 1:]
                        if not any(tail[i] == "exit" and tail[i + 1].isdigit() and int(tail[i + 1]) != 0
                                   for i in range(len(tail) - 1)):
                            result.pop()
                            result.append(["$ignored-error"])
                        break
                else:
                    current.append(token)
            if current:
                result.append(current)
        return result

    def contract(self, token: str) -> tuple[str, str] | None:
        token = token.split("=", 1)[-1].removeprefix("./")
        if token not in self.files or commands_detect.local_file(self.repo, token) is None:
            return None
        for protocol, definition in self.policy["protocols"].items():
            if any(commands_detect.glob_regex(pattern).match(token) for pattern in definition["paths"]):
                return protocol, token
        return None

    def python_validator(self, relative: str, caller: str, group: list[dict[str, Any]]) -> None:
        """Recognize imported validators with JSON file inputs, without executing Python."""
        text = self.read(relative)
        if text is None:
            return
        try:
            tree = ast.parse(text)
        except SyntaxError:
            self.unknown.append(f"Python 校验入口无法解析：{relative}")
            return
        validators = {}
        json_modules = set()
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "openapi_spec_validator":
                for name in node.names:
                    if name.name in self.policy.get("python_validators", []):
                        validators[name.asname or name.name] = name.name
            if isinstance(node, ast.Import):
                json_modules.update(name.asname or name.name for name in node.names if name.name == "json")
            # Falcon handles a missing dependency explicitly.
            if isinstance(node, ast.Try):
                for child in node.body:
                    if isinstance(child, ast.ImportFrom) and child.module == "openapi_spec_validator":
                        for name in child.names:
                            if name.name in self.policy.get("python_validators", []):
                                validators[name.asname or name.name] = name.name
        functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        guarded = [n for n in tree.body if isinstance(n, ast.If)
                   and ast.dump(n.test) == ast.dump(ast.parse('__name__ == "__main__"', mode="eval").body)]
        roots = [call.func.id for guard in guarded for node in guard.body if isinstance(node, ast.Expr)
                 for call in ast.walk(node)
                 if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id in functions]
        exit_roots = {call.args[0].func.id for guard in guarded for node in guard.body if isinstance(node, ast.Expr)
                      for call in ast.walk(node)
                      if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                      and isinstance(call.func.value, ast.Name) and call.func.value.id == "sys"
                      and call.func.attr == "exit" and call.args and isinstance(call.args[0], ast.Call)
                      and isinstance(call.args[0].func, ast.Name)}
        if not validators or not roots:
            self.unknown.append(f"Python 入口未关联可识别且实际调用的校验函数：{relative}")
            return
        globals_ = {target.id: node.value for node in tree.body if isinstance(node, ast.Assign)
                    for target in node.targets if isinstance(target, ast.Name)}

        def repository_root(expression: ast.AST, seen: frozenset[str] = frozenset()) -> bool:
            if isinstance(expression, ast.Name) and expression.id in globals_ and expression.id not in seen:
                return repository_root(globals_[expression.id], seen | {expression.id})
            if isinstance(expression, ast.Constant):
                return expression.value == "."
            if isinstance(expression, ast.Call) and isinstance(expression.func, ast.Name) \
                    and expression.func.id == "Path" and expression.args:
                return isinstance(expression.args[0], ast.Constant) and expression.args[0].value == "."
            # Path(__file__).resolve().parents[N], where N reaches the repository root.
            expected = ast.parse(f"Path(__file__).resolve().parents[{len(Path(relative).parts) - 1}]",
                                 mode="eval").body
            return ast.dump(expression) == ast.dump(expected)

        def patterns(expression: ast.AST) -> list[str]:
            if isinstance(expression, ast.Call) and isinstance(expression.func, ast.Attribute):
                if expression.func.attr in ("glob", "rglob") and expression.args:
                    value = expression.args[0]
                    if repository_root(expression.func.value) and isinstance(value, ast.Constant) \
                            and isinstance(value.value, str):
                        prefix = "**/" if expression.func.attr == "rglob" else ""
                        return [prefix + value.value]
                    return []
                if expression.func.attr == "check_output" and expression.args:
                    args = expression.args[0]
                    if isinstance(args, (ast.List, ast.Tuple)):
                        values = [item.value for item in args.elts if isinstance(item, ast.Constant)]
                        cwd = next((k.value for k in expression.keywords if k.arg == "cwd"), ast.Constant("."))
                        if values[:2] == ["git", "ls-files"] and "--" in values and repository_root(cwd):
                            return [f"**/{v}" if "/" not in v else v
                                    for v in values[values.index("--") + 1:] if isinstance(v, str)]
            return [p for child in ast.iter_child_nodes(expression) for p in patterns(child)]

        visited = set()
        for root in roots:
            if root in visited:
                continue
            visited.add(root)
            function = functions[root]
            assignments = {target.id: node.value for node in ast.walk(function)
                           if isinstance(node, ast.Assign) for target in node.targets
                           if isinstance(target, ast.Name)}
            definitions: dict[str, list[ast.AST]] = {}
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            definitions.setdefault(target.id, []).append(node.value)
            parents = {child: parent for parent in ast.walk(function) for child in ast.iter_child_nodes(parent)}

            def ancestors(node: ast.AST) -> list[ast.AST]:
                result = []
                while node in parents:
                    node = parents[node]
                    result.append(node)
                return result

            def resolve(expression: ast.AST, seen: frozenset[str] = frozenset()) -> ast.AST:
                if isinstance(expression, ast.Name) and expression.id in assignments and expression.id not in seen:
                    return resolve(assignments[expression.id], seen | {expression.id})
                return expression

            def input_patterns(expression: ast.AST, seen: frozenset[str] = frozenset()) -> list[str]:
                found = patterns(expression)
                for node in ast.walk(expression):
                    if isinstance(node, ast.Name) and node.id not in seen:
                        values = definitions.get(node.id, [])
                        # Only lossless sorting/deduplication and removal of empty paths may
                        # refine a previously discovered file list. Replacing it is unknown.
                        for value in values[1:]:
                            calls = [n for n in ast.walk(value) if isinstance(n, ast.Call)]
                            if not calls or not any(isinstance(n, ast.Name) and n.id == node.id
                                                    for n in ast.walk(value)):
                                return []
                            for refinement in calls:
                                if not isinstance(refinement.func, ast.Name) or refinement.func.id not in (
                                        "sorted", "set", "list", "tuple", "filter"):
                                    return []
                                if refinement.func.id == "filter" and (not refinement.args or not isinstance(
                                        refinement.args[0], ast.Constant) or refinement.args[0].value is not None):
                                    return []
                        for value in values:
                            found.extend(input_patterns(value, seen | {node.id}))
                return found

            for call in ast.walk(function):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "validate" and not call.args and not call.keywords):
                    continue
                constructor = resolve(call.func.value)
                if not (isinstance(constructor, ast.Call) and isinstance(constructor.func, ast.Name)
                        and constructor.func.id in validators and constructor.args):
                    continue
                load = resolve(constructor.args[0])
                if not (isinstance(load, ast.Call) and isinstance(load.func, ast.Attribute)
                        and isinstance(load.func.value, ast.Name) and load.func.value.id in json_modules
                        and load.func.attr == "load" and load.args):
                    continue
                handle = load.args[0]
                opens = [item.context_expr for node in ast.walk(function) if isinstance(node, ast.With)
                         for item in node.items if isinstance(handle, ast.Name)
                         and isinstance(item.optional_vars, ast.Name) and item.optional_vars.id == handle.id]
                if isinstance(handle, ast.Call):
                    opens.append(handle)
                inputs = []
                for opening in opens:
                    if not isinstance(opening, ast.Call):
                        continue
                    path = None
                    if isinstance(opening.func, ast.Name) and opening.func.id == "open" and opening.args:
                        path = opening.args[0]
                    elif isinstance(opening.func, ast.Attribute) and opening.func.attr == "open":
                        path = opening.func.value
                    if path is None:
                        continue
                    if not isinstance(path, (ast.Name, ast.Constant)) and not (
                            isinstance(path, ast.BinOp) and isinstance(path.op, ast.Div)
                            and repository_root(path.left)):
                        continue
                    names = {n.id for n in ast.walk(path) if isinstance(n, ast.Name)}
                    for loop in ancestors(call):
                        if isinstance(loop, ast.For) and isinstance(loop.target, ast.Name) and loop.target.id in names:
                            for pattern in input_patterns(loop.iter):
                                inputs.extend(match for name in sorted(self.files)
                                              if commands_detect.glob_regex(pattern).match(name)
                                              and (match := self.contract(name)) and match[0] == "openapi")
                    if isinstance(path, ast.Constant) and isinstance(path.value, str):
                        match = self.contract(path.value)
                        if match and match[0] == "openapi":
                            inputs.append(match)
                enclosing = ancestors(call)
                # Conditional validation and exceptions that are swallowed are not certified.
                conditional = any(isinstance(n, (ast.If, ast.While, ast.FunctionDef)) and n is not function
                                  for n in enclosing)
                tries = [n for n in enclosing if isinstance(n, ast.Try)]
                enforcing = not conditional
                top = next((node for node in enclosing if parents.get(node) is function), call)
                before = function.body[:function.body.index(top)] if top in function.body else []
                enforcing = enforcing and not any(isinstance(node, ast.Return) for node in before)
                enforcing = enforcing and not any(name in assignments or name in globals_ for name in validators)
                for block in tries:
                    for handler in block.handlers:
                        reraises = any(isinstance(n, ast.Raise) for n in handler.body)
                        counters = {n.target.id for n in handler.body if isinstance(n, ast.AugAssign)
                                    and isinstance(n.target, ast.Name) and isinstance(n.op, ast.Add)
                                    and isinstance(n.value, ast.Constant) and n.value.value == 1}
                        returns_failure = any(
                            isinstance(n, ast.Return) and isinstance(n.value, ast.IfExp)
                            and isinstance(n.value.test, ast.Name) and n.value.test.id in counters
                            and isinstance(n.value.body, ast.Constant) and n.value.body.value == 1
                            and isinstance(n.value.orelse, ast.Constant) and n.value.orelse.value == 0
                            for n in function.body)
                        resets = any(isinstance(n, ast.Assign) and any(
                            isinstance(target, ast.Name) and target.id in counters for target in n.targets)
                            for n in [*handler.body, *function.body[function.body.index(top) + 1:]]) \
                            if top in function.body else True
                        enforcing = enforcing and (reraises or (returns_failure and not resets and root in exit_roots))
                if inputs and enforcing:
                    group.append({"kind": "check", "contracts": sorted(set(inputs)), "source": relative,
                                  "caller": caller, "line": call.lineno,
                                  "tool": f"openapi-spec-validator:{validators[constructor.func.id]}",
                                  "known_tool": True, "operation": "interface_validation"})
                    return
        self.unknown.append(f"Python 校验调用、真实 JSON 输入或失败传播无法完整静态关联：{relative}")

    def command(self, tokens: list[str], source: str, group: list[dict[str, Any]],
                depth: int, active: set[str]) -> None:
        self.commands += 1
        if depth > self.max_depth or self.commands > self.max_commands:
            self.unknown.append(f"调用链超过静态解析上限：{source}")
            return
        while tokens and re.fullmatch(r"[A-Za-z_]\w*=.*", tokens[0]):
            tokens = tokens[1:]
        if not tokens:
            return
        if tokens[0] in ("echo", "printf", "true", "false", "exit", "test"):
            return
        if tokens[0] == "env":
            self.command(tokens[1:], source, group, depth + 1, active)
            return
        if tokens[0] == "make":
            targets = [x for x in tokens[1:] if not x.startswith("-") and "=" not in x]
            if any(x.startswith("-") for x in tokens[1:]):
                self.unknown.append(f"不展开带选项的 make 调用：{source}")
                return
            for target in targets:
                self.make(target, source, group, depth + 1, active)
            return
        script = None
        if tokens[0] in ("bash", "sh", "python", "python3"):
            script = tokens[1] if len(tokens) > 1 and not tokens[1].startswith("-") else None
        elif tokens[0].startswith(("./", "scripts/")):
            script = tokens[0]
        if script and Path(script).suffix in (".sh", ".bash"):
            relative = script.removeprefix("./")
            key = f"script:{relative}"
            if key in active:
                self.unknown.append(f"脚本调用循环：{relative}")
                return
            text = self.read(relative)
            if text is not None:
                # Conditional/function/heredoc bodies are not unconditional checks.
                if re.search(r"(?m)^\s*(?:if\b|for\b|while\b|case\b|function\b|\w+\s*\(\)|.*<<)", text):
                    self.unknown.append(f"动态脚本不能完整静态展开：{relative}")
                    return
                segments = self.segments(text)
                if len(segments) > 1 and not re.search(r"(?m)^\s*set\s+-[A-Za-z]*e", text):
                    self.unknown.append(f"多命令脚本未声明遇错退出：{relative}")
                    return
                for segment in segments:
                    self.command(segment, relative, group, depth + 1, active | {key})
            return
        if script and Path(script).suffix == ".py":
            self.python_validator(script.removeprefix("./"), source, group)
            return
        if script:
            self.unknown.append(f"脚本语言不能完整静态展开：{source}")
            return
        if any("$" in token or "`" in token for token in tokens):
            self.unknown.append(f"动态命令未展开：{source}")
            return
        command = " ".join(tokens)
        contracts = [item for token in tokens if (item := self.contract(token))]
        tool_name = Path(tokens[0]).name
        known = next((t for t in self.policy["tools"] if
                      re.search(t["command"], command)), None)
        operations = " ".join(token for token in tokens[1:]
                              if token.startswith("-") or token in self.policy["operation_tokens"])
        mode = "check" if known and any(re.search(pattern, operations) for pattern in known.get("checks", [])) else None
        if mode is None and contracts and any(re.search(pattern, operations)
                                              for pattern in self.policy["check_operations"]):
            mode = "check"
        if contracts and mode == "check":
            group.append({"kind": "check", "contracts": contracts, "source": source,
                          "tool": tool_name, "known_tool": known is not None, "operation": "interface_validation"})
        # Generation alone cannot pass C2/C3. Explicit output can be compared
        # with an enforcing git diff in the same reachable invocation.
        outputs = []
        for index, token in enumerate(tokens[:-1]):
            if token in self.policy["output_options"]:
                output = tokens[index + 1].removeprefix("./")
                if output in self.files and commands_detect.local_file(self.repo, output) is not None:
                    outputs.append(output)
        local_generator = tokens[:2] == ["go", "run"] and len(tokens) > 2
        if local_generator:
            directory = tokens[2].removeprefix("./")
            local_generator = any(name.startswith(directory.rstrip("/") + "/") and name.endswith(".go")
                                  for name in self.files)
        if contracts and outputs and (known is not None or local_generator):
            group.append({"kind": "generate", "contracts": contracts, "outputs": outputs,
                          "source": source, "tool": tool_name})
        if tokens[:2] == ["git", "diff"] and "--quiet" in tokens and "--" in tokens:
            paths = [x.removeprefix("./") for x in tokens[tokens.index("--") + 1:]]
            if paths:
                group.append({"kind": "compare", "paths": paths, "source": source, "tool": "git diff --quiet"})
        if contracts and mode is None and not outputs:
            self.unknown.append(f"接口操作未关联到可识别校验机制：{source}")

    def make(self, target: str, caller: str, group: list[dict[str, Any]],
             depth: int, active: set[str]) -> None:
        if depth > self.max_depth:
            self.unknown.append(f"make 调用链超过静态解析上限：{caller}")
            return
        relative = next((name for name in ("Makefile", "makefile", "GNUmakefile") if name in self.files), "Makefile")
        key = f"{relative}:{target}"
        if key in active:
            self.unknown.append(f"Makefile 调用循环：{key}")
            return
        text = self.read(relative)
        if text is None:
            return
        if re.search(r"(?m)^(?:-?include\b|ifeq\b|ifneq\b|ifdef\b|ifndef\b|define\b)|\.ONESHELL", text):
            self.unknown.append(f"Makefile 条件或 include 不完整静态展开：{relative}")
            return
        targets: dict[str, tuple[list[str], list[str]]] = {}
        current = None
        for line in text.replace("\\\n", " ").splitlines():
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*:(?![=])(.*)", line)
            if match:
                current = match[1]
                deps = match[2].split("#", 1)[0].strip()
                targets.setdefault(current, ([], []))[0].extend(deps.split())
            elif current and line.startswith("\t"):
                targets[current][1].append(line.lstrip("\t"))
            elif line.strip() and not line.startswith("#"):
                current = None
        if target not in targets:
            self.unknown.append(f"无法定位 make 目标：{key}（来源 {caller}）")
            return
        deps, lines = targets[target]
        for dependency in deps:
            if dependency in targets:
                self.make(dependency, key, group, depth + 1, active | {key})
            elif "$" in dependency:
                self.unknown.append(f"动态 make 依赖未展开：{key}")
        for line in lines:
            if line.startswith("-"):
                self.unknown.append(f"忽略错误的 make recipe 不作为通过证据：{key}")
                continue
            for segment in self.segments(line):
                self.command(segment, key, group, depth + 1, active | {key})

    def ci(self, relative: str) -> None:
        text = self.read(relative)
        if text is None:
            return
        try:
            document = yaml.safe_load(text)
        except yaml.YAMLError:
            self.unknown.append(f"CI YAML 无法解析：{relative}")
            return

        def walk(value: Any, path: str) -> None:
            if isinstance(value, dict):
                if value.get("continue-on-error") is True or value.get("allow_failure") is True:
                    self.unknown.append(f"CI 允许失败，不作为强制校验证据：{relative}:{path}")
                    return
                for key, child in value.items():
                    if key in ("run", "commands", "script", "before_script", "after_script"):
                        values = [child] if isinstance(child, str) else child if isinstance(child, list) else []
                        for index, command in enumerate(values):
                            if isinstance(command, str):
                                if re.search(r"(?m)^\s*(?:if\b|for\b|while\b|case\b|function\b|\w+\s*\(\)|.*<<)", command):
                                    self.unknown.append(f"动态 CI 命令块不能完整静态展开：{relative}:{path}/{key}/{index}")
                                    continue
                                group: list[dict[str, Any]] = []
                                self.groups.append(group)
                                for segment in self.segments(command):
                                    self.command(segment, f"{relative}:{path}/{key}/{index}", group, 0, set())
                    else:
                        walk(child, f"{path}/{key}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, f"{path}/{index}")
        walk(document, "")

    def result(self, ci_files: list[str]) -> dict[str, Any]:
        for relative in ci_files:
            self.ci(relative)
        checks = []
        for group in self.groups:
            for index, event in enumerate(group):
                if event["kind"] == "check":
                    checks.append(event)
                if event["kind"] == "compare":
                    for generation in group[:index]:
                        if generation["kind"] == "generate" and set(generation["outputs"]) <= set(event["paths"]):
                            checks.append({"kind": "check", "contracts": generation["contracts"],
                                           "source": generation["source"], "comparison_source": event["source"],
                                           "tool": f'{generation["tool"]} + git diff --quiet',
                                           "known_tool": True, "operation": "generated_consistency"})
        return {"checks": checks, "unknown": list(dict.fromkeys(self.unknown)),
                "sources": sorted(self.sources), "execution": "not_run",
                "limits": {"depth": self.max_depth, "files": self.max_files, "commands": self.max_commands}}
