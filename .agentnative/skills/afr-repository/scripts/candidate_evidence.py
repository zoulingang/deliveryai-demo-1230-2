"""独立、有界地读取指定 Git 提交中的候选入口；不执行仓库代码。"""
from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess


class GitSources:
    def __init__(self, repo: Path, revision: str, bounds: dict):
        self.repo, self.revision, self.bounds = repo, revision, bounds
        self.files: dict[str, tuple[str, int]] = {}
        self.executable: set[str] = set()
        self.cache: dict[str, str | None] = {}
        self.limits: list[str] = []
        self.rejected = 0
        commit = self.git("rev-parse", "--verify", revision + "^{commit}").strip()
        if commit != revision:
            raise ValueError("subject_revision_unavailable")
        tree = self.git("ls-tree", "-rlz", revision)
        if len(tree) > bounds["tree_bytes"]:
            raise ValueError("tree_limit")
        for record in tree.split("\0"):
            if not record:
                continue
            meta, path = record.split("\t", 1)
            mode, kind, oid, size = meta.split()
            if mode in ("100644", "100755") and kind == "blob" and self.allowed(path):
                self.files[path] = (oid, int(size))
                if mode == "100755":
                    self.executable.add(path)

    def git(self, *args: str) -> str:
        try:
            result = subprocess.run(
                ["git", "-C", str(self.repo), *args], capture_output=True,
                timeout=15, check=True, env=self.git_env())
            return result.stdout.decode("utf-8")
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as error:
            raise ValueError("git_source_unavailable") from error

    @staticmethod
    def git_env():
        import os
        # 不使用用户设置的替换对象或外部 Git 工作树绑定。
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
        return env

    @staticmethod
    def allowed(path: str) -> bool:
        parts = PurePosixPath(path).parts
        return not any(part in {
            "..", ".git", "vendor", "node_modules", "third_party", "reports",
            "evidence", "archive", "changelog", ".venv",
        } for part in parts) and not path.startswith("/")

    def resolve(self, base: str, path: str) -> str | None:
        if not path or re.search(r"[$`<>]|://", path) or path.startswith(("/", "~")):
            return None
        parts: list[str] = []
        for part in PurePosixPath(base, path).parts:
            if part == "..":
                if not parts:
                    return None
                parts.pop()
            elif part != ".":
                parts.append(part)
        joined = "/".join(parts)
        return joined if self.allowed(joined) else None

    def read(self, path: str) -> str | None:
        if path in self.cache:
            return self.cache[path]
        if path not in self.files:
            self.rejected += 1
            return None
        oid, size = self.files[path]
        if len(self.cache) >= self.bounds["files"] or size > self.bounds["file_bytes"]:
            self.limits.append("file_count_limit" if len(self.cache) >= self.bounds["files"]
                               else "file_size_limit")
            return None
        self.cache[path] = None
        try:
            self.cache[path] = self.git("cat-file", "blob", oid)
        except ValueError:
            self.limits.append("blob_unreadable")
        return self.cache[path]

    def module(self, cwd: str) -> bool:
        path = PurePosixPath(cwd)
        while True:
            if str(path / "go.mod") in self.files:
                return True
            if str(path) == ".":
                return False
            path = path.parent

    def directory(self, path: str) -> bool:
        return not path or any(name.startswith(path + "/") for name in self.files)


class Discovery:
    def __init__(self, sources: GitSources, operations: dict):
        self.sources, self.operations = sources, operations
        self.candidates: list[dict] = []
        self.seen: set[tuple] = set()
        self.visiting: set[tuple] = set()

    def add(self, operation: str, source: str, line: int, definition: str, definition_line: int,
            cwd: str, chain: list[dict]):
        key = (operation, source, line, definition, definition_line, cwd)
        if key in self.seen:
            return
        if len(self.candidates) >= self.sources.bounds["candidates"]:
            self.sources.limits.append("candidate_limit")
            return
        self.seen.add(key)
        self.candidates.append({
            "id": "candidate-" + str(len(self.candidates) + 1),
            "operation": operation, "source": source, "line": line,
            "definition": definition, "definition_line": definition_line,
            "definition_blob": self.sources.files[definition][0],
            "source_blob": self.sources.files[source][0], "cwd": cwd or ".",
            "chain": chain, "confidence": "static_candidate",
        })

    def shell(self, text: str, path: str, line: int, cwd: str = "",
              origin: tuple | None = None, depth: int = 0, args: list[str] | None = None,
              chain: list[dict] | None = None):
        chain = chain or []
        if depth > self.sources.bounds["hops"]:
            self.sources.limits.append("reference_depth_limit")
            return
        if "\n" not in text:
            try:
                wrapped = shlex.split(text, comments=True)
            except ValueError:
                wrapped = []
            if len(wrapped) >= 3 and wrapped[0] in ("sh", "bash") and wrapped[1] == "-c":
                self.shell(wrapped[2], path, line, cwd, origin, depth + 1, args, chain)
                return
        # 固定列表循环支持 Force 文档及 Falcon build.sh；动态循环只披露缺口。
        loop = re.search(r'^\s*for\s+(\w+)\s+in\s+([^;\n]+)\s*;\s*do\b(.*?)\bdone\b',
                         text, re.S | re.M)
        if loop:
            self.shell(text[:loop.start()], path, line, cwd, origin, depth, args, chain)
            var, values, body = loop.groups()
            try:
                values_list = shlex.split(values)
            except ValueError:
                values_list = []
            if values_list == ["$@"]:
                default = re.search(r"set\s+--\s+([a-zA-Z0-9_ ./-]+)", text[:loop.start()])
                values_list = args or (shlex.split(default.group(1)) if default else [])
            if not values_list or any(re.search(r"[$`*?]", value) for value in values_list):
                self.sources.limits.append("dynamic_loop")
            else:
                for value in values_list[:32]:
                    expanded = re.sub(r"\$\{" + var + r"\}|\$" + var + r"\b",
                                      lambda _: value, body)
                    # 常见脚本在进入循环前确定自身根目录。
                    expanded = expanded.replace("${root_dir}", cwd or ".").replace("$root_dir", cwd or ".")
                    expanded = re.sub(r"\bcase\b.*?\besac\b",
                                      lambda match: "\n" * match.group().count("\n"),
                                      expanded, flags=re.S)
                    self.shell(expanded, path, line + text[:loop.start(3)].count("\n"),
                               cwd, origin, depth + 1, args, chain)
                if len(values_list) > 32:
                    self.sources.limits.append("loop_limit")
            self.shell(text[loop.end():], path, line + text[:loop.end()].count("\n"),
                       cwd, origin, depth, args, chain)
            return
        # 按真实 shell 的注释与引号规则分词；echo 参数里的命令不会再次解析。
        for offset, raw_line in enumerate(text.splitlines()):
            if re.match(r"^\s*\w+=.*\$\(", raw_line):
                continue
            if re.search(r"\|\|\s*(?:true|:|echo|printf)\b", raw_line):
                continue
            if re.match(r"^\s*(?:false|exit\s+\d+)\s*&&", raw_line):
                continue
            try:
                lexer = shlex.shlex(raw_line, posix=True, punctuation_chars=";&|()")
                lexer.whitespace_split = True
                tokens = list(lexer)
            except ValueError:
                if re.search(r"\b(?:go|make|sh|bash)\b", raw_line):
                    self.sources.limits.append("shell_parse_gap")
                continue
            segments: list[list[str]] = [[]]
            for token in tokens:
                if token and all(char in ";&|()" for char in token):
                    segments.append([])
                else:
                    segments[-1].append(token)
            local_cwd = cwd
            for words in segments:
                while words and (re.fullmatch(r"\w+=.*", words[0]) or words[0] in ("$", "@")):
                    words.pop(0)
                if not words:
                    continue
                command = words[0].lstrip("@")
                current_line = line + offset
                if command in ("echo", "printf", "return", "exit", "set", "case", "if", "then", "fi"):
                    continue
                if command == "cd" and len(words) == 2:
                    resolved = self.sources.resolve(local_cwd, words[1])
                    if resolved is None or not self.sources.directory(resolved):
                        if "$" in words[1]:
                            self.sources.limits.append("dynamic_directory")
                        else:
                            self.sources.rejected += 1
                        break
                    local_cwd = resolved
                elif command in ("sh", "bash"):
                    if "--noexec" in words or any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", word)
                                                 for word in words[1:]):
                        continue
                    if len(words) >= 3 and words[1] == "-c":
                        self.shell(words[2], path, current_line, local_cwd, origin,
                                   depth + 1, args, chain)
                    elif len(words) >= 2 and not words[1].startswith("-"):
                        self.script(words[1], words[2:], path, current_line, local_cwd,
                                    origin or (path, current_line), depth, chain)
                elif command.startswith("./") or command.endswith(".sh"):
                    self.script(command, words[1:], path, current_line, local_cwd,
                                origin or (path, current_line), depth, chain)
                elif command == "make":
                    if any(word in ("-n", "--just-print", "--dry-run", "--recon", "-q", "--question")
                           or re.fullmatch(r"-[a-zA-Z]*[nq][a-zA-Z]*", word) for word in words[1:]):
                        continue
                    if any(word.startswith("-") for word in words[1:]):
                        self.sources.limits.append("make_options_unresolved")
                        continue
                    for target in words[1:] or [""]:
                        self.make(target, path, current_line, local_cwd,
                                  origin or (path, current_line), depth, chain)
                elif command == "go" and self.sources.module(local_cwd):
                    for operation, patterns in self.operations.items():
                        if any(words[1:1 + len(pattern)] == pattern for pattern in patterns):
                            arguments = words[1:]
                            # 输出文件名动态变化不影响构建入口本身；输入范围仍需固定。
                            arguments = [word for index, word in enumerate(arguments)
                                         if word != "-o" and (index == 0 or arguments[index - 1] != "-o")]
                            if any("$" in word or "`" in word for word in arguments):
                                self.sources.limits.append("dynamic_go_arguments")
                                continue
                            targets = [word for word in arguments[1:]
                                       if word.startswith("./") and "..." not in word]
                            if any((resolved := self.sources.resolve(local_cwd, target)) is None
                                   or (resolved not in self.sources.files
                                       and not self.sources.directory(resolved)) for target in targets):
                                self.sources.rejected += 1
                                continue
                            self.add(operation, *(origin or (path, current_line)),
                                     path, current_line, local_cwd, chain)
            if "(" not in tokens:
                cwd = local_cwd

    def script(self, target, args, path, line, cwd, origin, depth, chain):
        resolved = self.sources.resolve(cwd, target)
        if not resolved:
            self.sources.rejected += 1
            return
        text = self.sources.read(resolved)
        if text is None:
            return
        key = (resolved, tuple(args))
        if key in self.visiting:
            self.sources.limits.append("reference_cycle")
            return
        self.visiting.add(key)
        self.shell(text, resolved, 1, cwd, origin, depth + 1, args,
                   [*chain, {"path": path, "line": line}, {"path": resolved, "line": 1}])
        self.visiting.remove(key)

    def make(self, target, path, line, cwd, origin, depth, chain):
        if depth >= self.sources.bounds["hops"]:
            self.sources.limits.append("reference_depth_limit")
            return
        makefile = self.sources.resolve(cwd, "Makefile")
        text = self.sources.read(makefile) if makefile else None
        if text is None:
            return
        definitions = {}
        current = []
        for number, raw in enumerate(text.splitlines(), 1):
            match = re.match(r"^([a-zA-Z0-9_. -]+):([^=].*)?$", raw)
            if match:
                current = match.group(1).split()
                for name in current:
                    definitions[name] = (number, (match.group(2) or "").split(), [])
            elif raw.startswith("\t"):
                for name in current:
                    definitions[name][2].append((number, raw.strip()))
            elif raw.strip() and not raw.startswith("#"):
                current = []
        target = target or next((name for name in definitions if not name.startswith(".")), "")
        key = (makefile, target)
        if key in self.visiting:
            self.sources.limits.append("reference_cycle")
            return
        if target not in definitions:
            self.sources.rejected += 1
            return
        self.visiting.add(key)
        before = len(self.candidates)
        _, prerequisites, recipes = definitions[target]
        for prerequisite in prerequisites:
            if prerequisite in definitions:
                self.make(prerequisite, path, line, cwd, origin, depth + 1, chain)
            elif "$" in prerequisite or "%" in prerequisite:
                self.sources.limits.append("dynamic_make_prerequisite")
        for number, recipe in recipes:
            if recipe.startswith("-"):  # make 忽略错误的 recipe
                continue
            self.shell(recipe, makefile, number, cwd, origin, depth + 1, None,
                       [*chain, {"path": makefile, "line": number}])
        if target == "verify" and len(self.candidates) > before:
            self.add("verify", *origin, makefile, definitions[target][0], cwd, chain)
        self.visiting.remove(key)

    def documents(self):
        queue = [(path, 0) for path in sorted(self.sources.files)
                 if PurePosixPath(path).name.lower() in ("readme.md", "agents.md", "contributing.md")
                 and ("/" not in path or str(PurePosixPath(path).parent / "go.mod") in self.sources.files)]
        visited = set()
        while queue:
            path, depth = queue.pop(0)
            if path in visited:
                continue
            visited.add(path)
            if depth > self.sources.bounds["hops"]:
                self.sources.limits.append("document_depth_limit")
                continue
            text = self.sources.read(path)
            if text is None:
                continue
            base = str(PurePosixPath(path).parent)
            # 文档约定根目录执行；模块 README 从模块目录执行。
            cwd = base if str(PurePosixPath(base) / "go.mod") in self.sources.files else ""
            fence, block, first = None, [], 1
            for number, raw in enumerate(text.splitlines(), 1):
                match = re.match(r"^\s*(`{3,}|~{3,})(.*)$", raw)
                if match:
                    if fence is None:
                        fence = (match.group(1)[0], match.group(2).strip().lower())
                        block, first = [], number + 1
                    elif match.group(1)[0] == fence[0]:
                        if fence[1] in ("", "sh", "shell", "bash", "console"):
                            self.shell("\n".join(block), path, first, cwd)
                        fence = None
                    continue
                if fence is not None:
                    block.append(raw)
                else:
                    for inline in re.findall(r"(?<!`)`([^`\n]+)`(?!`)", raw):
                        self.shell(inline, path, number, cwd)
                for link in re.findall(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)", raw):
                    resolved = self.sources.resolve(base, link.split("#", 1)[0])
                    if resolved and resolved.lower().endswith(".md") and resolved in self.sources.files:
                        queue.append((resolved, depth + 1))
            if fence and fence[1] in ("", "sh", "shell", "bash", "console"):
                self.sources.limits.append("unclosed_shell_fence")


def discover(repo: Path, revision: str, settings: dict) -> dict:
    try:
        sources = GitSources(repo, revision, settings["bounds"])
    except ValueError as error:
        return {"status": "unavailable", "candidates": [], "limits": [str(error)],
                "conflicts": [], "revision": revision}
    discovery = Discovery(sources, settings["operations"])
    discovery.documents()
    return {
        "status": "partial" if sources.limits else "checked", "revision": revision,
        "candidates": discovery.candidates, "conflicts": [],
        "limits": sorted(set(sources.limits)), "files_read": len(sources.cache),
        "rejected_references": sources.rejected,
        "scope": "documented_go_commands_scripts_and_make",
        "tree_sha256": hashlib.sha256(
            "\n".join(f"{path}:{oid}" for path, (oid, _) in sorted(sources.files.items())).encode()
        ).hexdigest(),
    }
