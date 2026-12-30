"""发现环境文档引用、读取指定远端证据；每轮固定 revision 并缓存正文。"""
from __future__ import annotations

import base64
import binascii
import json
import re
import subprocess
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit


ENVIRONMENT_PATTERNS = tuple(
    f"docs/{directory}/**/*.md"
    for directory in ("environments", "environment", "enviroment")
)


def markdown_blocks(content: str) -> str:
    """排除注释和块级代码示例，保留正文中的行内代码路径。"""
    content = re.sub(r"<!--.*?-->", "", content, flags=re.S)
    lines, fence = [], None
    for line in content.splitlines():
        match = re.match(r"^\s{0,3}(`{3,}|~{3,})", line)
        if match:
            marker = match[1]
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            continue
        if fence is None and not re.match(r"^(?: {4}|\t)", line):
            lines.append(line)
    return "\n".join(lines)


def markdown_prose(content: str) -> str:
    """排除注释和代码示例，保留 Markdown 正文。"""
    return re.sub(r"`+[^`\n]*`+", "", markdown_blocks(content))


def markdown_links(content: str) -> list[str]:
    """提取文档链接，排除注释、代码和图片；支持引用式链接与自动链接。"""
    content = markdown_prose(content)
    definitions = {}
    def definition(match):
        definitions[" ".join(match[1].split()).casefold()] = match[2] or match[3]
        return ""
    content = re.sub(
        r'(?m)^\s{0,3}\[([^\]]+)\]:\s*(?:<([^>]+)>|(\S+)).*$',
        definition, content,
    )
    content = re.sub(r"!\[[^\]]*\](?:\([^)]*\)|\[[^\]]*\])?", "", content)
    links = []
    # A balanced pair in a URL is common in Codebase filenames.
    for match in re.finditer(
        r'\[[^\]]+\]\(\s*(?:<([^>]+)>|((?:[^()\s]|\([^()\n]*\))+))(?:\s+["\'][^\n]*?["\'])?\s*\)',
        content,
    ):
        links.append(match[1] or match[2])
    content = re.sub(r"\[[^\]]+\]\([^)]*\)", "", content)
    for match in re.finditer(r"\[([^\]]+)\](?:\[([^\]]*)\])?", content):
        key = " ".join((match[2] or match[1]).split()).casefold()
        if key in definitions:
            links.append(definitions[key])
    links.extend(re.findall(r"<(https?://[^>\s]+)>", content))
    return list(dict.fromkeys(links))


def codebase_source(url: str) -> dict | None:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "code.byted.org":
        return None
    match = re.fullmatch(r"/(.+?)/(?:blob|raw)/([^/]+)/(.+)", parsed.path)
    if not match:
        return None
    repository, ref, path = (unquote(item) for item in match.groups())
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", repository)
            or not ref or ref.startswith("-") or not valid_path(path)):
        raise ValueError("Codebase 文档引用的仓库、版本或路径不合法")
    return {"repository": repository, "ref": ref, "documents": [path]}


def discover_environment(repo, files, text, local_file, cache):
    """本地引用最多四跳；远端仅读取直接文档，不递归展开远端仓库。"""
    import fnmatch
    import posixpath
    seeds = sorted({
        path for path in files
        if path in {"README.md", "AGENTS.md"} or any(
            fnmatch.fnmatch(path, pattern)
            or fnmatch.fnmatch(path, pattern.replace("/**/", "/"))
            for pattern in ENVIRONMENT_PATTERNS)
    })
    documents, errors, chains = {}, {}, {}
    queue = [(path, [path], 0) for path in seeds]
    pending_chains = {}
    seen = set()
    count = 0
    while queue:
        path, chain, depth = queue.pop(0)
        chain = pending_chains.get(path, chain)
        depth = len(chain) - 1
        if path in seen:
            continue
        seen.add(path)
        if local_file(repo, path) is None:
            errors[path] = "引用不是当前仓库拥有的普通文件"
            continue
        content = text(path)
        documents[path] = {"path": path, "content": content}
        chains.setdefault(path, chain)
        for link in markdown_links(content):
            count += 1
            if count > 128:
                errors[path] = "环境文档引用超过 128 条，已停止展开"
                return documents, errors, chains
            try:
                remote = codebase_source(link)
                if remote:
                    if depth >= 4:
                        raise ValueError("环境文档引用超过四跳，已停止展开")
                    loaded, failures = load([remote], cache)
                    documents.update(loaded)
                    errors.update({label: f"{' -> '.join(chain)} -> {link}: {error}"
                                   for label, error in failures.items()})
                    for label in loaded:
                        chains.setdefault(label, chain + [link, label])
                    continue
                parsed = urlsplit(link)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                target = unquote(parsed.path)
                if not target.lower().endswith(".md"):
                    continue
                target = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                if not valid_path(target):
                    raise ValueError("文档引用越过仓库边界或不是普通 Markdown 路径")
                if target in chain:
                    # 入口互链不等于来源不可读；已有正文与链路保留，不重复展开。
                    continue
                elif depth >= 4:
                    errors[target] = "环境文档引用超过四跳，已停止展开"
                else:
                    pending_chains.setdefault(target, chain + [target])
                    queue.append((target, chain + [target], depth + 1))
            except ValueError as error:
                errors[link] = f"{' -> '.join(chain)}: {error}"
    return documents, errors, chains


def valid_path(path: str) -> bool:
    return (
        isinstance(path, str)
        and not path.startswith(("/", "-"))
        and path.endswith(".md")
        and not any(part in {"", ".", ".."} for part in path.split("/"))
        and "\\" not in path
        and str(PurePosixPath(path)) == path
    )


def request(argv: list[str]) -> dict:
    result = subprocess.run(
        ["bytedcli", "--json", "codebase", "repo", *argv],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if result.returncode:
        # 不回显 CLI stderr，避免认证信息进入报告。
        raise RuntimeError(f"Codebase 命令失败（exit {result.returncode}）")
    payload = json.loads(result.stdout)
    if (not isinstance(payload, dict) or payload.get("status") != "success"
            or payload.get("error") or not isinstance(payload.get("data"), dict)):
        raise ValueError("Codebase 响应缺少 data 或返回错误")
    return payload["data"]


def lark_document(source: dict) -> dict:
    """只读取显式选定版本的飞书 Docx；不隐式授权、同步或导出其他文档。"""
    url, revision = source["url"], source["revision"]
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc not in {"bytedance.larkoffice.com", "bytedance.feishu.cn"}
            or not re.fullmatch(r"/docx/[A-Za-z0-9]+", parsed.path) or parsed.query or parsed.fragment
            or isinstance(revision, bool) or not isinstance(revision, int) or revision < 0):
        raise ValueError("飞书文档来源或版本非法")
    result = subprocess.run(["lark-cli", "docs", "+fetch", "--doc", url, "--revision-id", str(revision),
                             "--doc-format", "markdown", "--as", "user"],
                            capture_output=True, text=True, timeout=45, check=False)
    if result.returncode:
        raise RuntimeError(f"飞书文档读取失败（exit {result.returncode}）；未扩大授权")
    payload = json.loads(result.stdout)
    document = (payload.get("data") or {}).get("document") or {}
    token = parsed.path.rsplit("/", 1)[-1]
    if (payload.get("ok") is not True or document.get("document_id") != token
            or document.get("revision_id") != revision or not isinstance(document.get("content"), str)):
        raise ValueError("飞书文档响应与指定来源、版本不一致")
    content = document["content"]
    if "\x00" in content or len(content.encode("utf-8")) > 2_000_000:
        raise ValueError("飞书文档为二进制或超过 2 MB")
    return {"content": content, "path": url, "revision": revision, "source_url": url}


def load(sources: list[dict], cache: dict | None = None) -> tuple[dict[str, dict], dict[str, str]]:
    cache = {} if cache is None else cache
    documents, errors = {}, {}
    for source in sources:
        if "url" in source:
            label = f"{source['url']}@{source['revision']}"
            key = ("lark", source["url"], source["revision"])
            try:
                if key not in cache:
                    try:
                        cache[key] = lark_document(source)
                    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError) as error:
                        cache[key] = error
                if isinstance(cache[key], Exception):
                    raise cache[key]
                documents[label] = cache[key]
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError) as error:
                errors[label] = str(error)
            continue
        repository, ref = source["repository"], source["ref"]
        label = f"codebase://{repository}@{ref}"
        try:
            branch_key = (repository, ref)
            if branch_key not in cache:
                try:
                    if re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                        cache[branch_key] = ref
                    else:
                        data = request(["branch", "get", "-R", repository, "--name", ref])
                        cache[branch_key] = data["Branch"]["Commit"]["Id"]
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError) as error:
                    cache[branch_key] = error
            revision = cache[branch_key]
            if isinstance(revision, Exception):
                raise revision
            if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
                raise ValueError("分支响应缺少有效 commit SHA")
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError) as error:
            errors[label] = str(error)
            continue
        for path in source["documents"]:
            label = f"codebase://{repository}@{revision}/{path}"
            try:
                if not valid_path(path):
                    raise ValueError("证据路径必须是仓库内的普通 Markdown 相对路径")
                file_key = (repository, revision, path)
                if file_key in cache:
                    if isinstance(cache[file_key], Exception):
                        raise cache[file_key]
                    documents[label] = cache[file_key]
                    continue
                data = request(["file", path, "-R", repository, "--revision", revision])
                file = data["file"]
                if (data.get("path") != path or data.get("revision") != revision
                        or data.get("repository", {}).get("path") != repository
                        or data.get("meta", {}).get("Type") != "normal_file"
                        or file.get("Type") != "normal_file" or file.get("Path") != path
                        or file.get("Encoding") != "base64"
                        or any(file.get(key) for key in ("IsBinary", "IsLfs", "TooLarge", "Truncated",
                                                        "Symlink", "Submodule"))):
                    raise ValueError("共享文件响应与请求或普通文件类型不一致")
                content = base64.b64decode(file["Content"], validate=True).decode("utf-8")
                if "\x00" in content or len(content.encode("utf-8")) > 2_000_000:
                    raise ValueError("共享文件为二进制或超过 2 MB")
                documents[label] = {
                    "path": path, "content": content, "repository": repository,
                    "ref": ref, "revision": revision,
                }
                cache[file_key] = documents[label]
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError,
                    binascii.Error) as error:
                errors[label] = str(error)
                cache[(repository, revision, path)] = error
    return documents, errors
