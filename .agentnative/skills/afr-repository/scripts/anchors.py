"""agent-ready 锚点的唯一实现：标记格式、正文摘要、解析与 drift 判定。

begin 标记带上次写入时的正文摘要：

    <!-- agent-ready:begin <ID> sha256:<16 位 hex> -->      Markdown 等 HTML 注释风格
    # agent-ready:begin <ID> sha256:<16 位 hex>             .gitignore 等 # 注释风格

end 标记不变。摘要只记录"工具上次写进去的是什么"：下次写入前正文摘要对不上，说明锚点内
被人改过（drift），写入方必须拒绝覆盖，除非调用方显式 --force。没有摘要的旧格式标记照常识别，
不报 drift——没有信号好过错误信号；下次写入时补上摘要，一次性迁移。

所有读写锚点的模块都只经过这里，避免各处各写一份正则、新旧格式识别不一致。
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

DIGEST_HEX = 16
_DIGEST = r"(?: sha256:(?P<digest>[0-9a-f]{%d}))?" % DIGEST_HEX
#: # 注释风格的标记占满一行；只认行尾结束，避免 CHK-X 的标记匹配到 CHK-X1。
_LINE_END = r"(?=[ \t]*(?:\r?\n|\Z))"
_ANY_BEGIN = {
    "md": re.compile(r"<!-- agent-ready:begin (?P<id>\S+?)" + _DIGEST + r" -->"),
    "hash": re.compile(r"# agent-ready:begin (?P<id>\S+?)" + _DIGEST + _LINE_END),
}
_ANY_DIGEST = re.compile(r"(<!-- agent-ready:begin \S+?) sha256:[0-9a-f]{%d}(?= -->)"
                         r"|(# agent-ready:begin \S+?) sha256:[0-9a-f]{%d}%s" % (DIGEST_HEX, DIGEST_HEX, _LINE_END))

#: 生成器会原样带回的人工行：这些锚点里，人按约定改这些行不算 drift。
#: TODO 清单每个条目下以 `>` 开头的认领与判断依据行由 fix 保留（fixers._existing_human_notes），
#: 计入摘要的话，按约定写认领就会被判为人工修改，清单从此无法刷新。
HUMAN_LINE_PREFIX = {"TODO": ">"}


class AnchorError(ValueError):
    """锚点残缺或交错：继续替换会越界吞掉锚点外的人工内容，必须拒绝改写。"""


def _normalized(body: str) -> str:
    return body.replace("\r\n", "\n").replace("\r", "\n").strip()


def digest(body: str, anchor_id: str = "") -> str:
    """正文摘要：strip 后、换行统一为 LF 的 UTF-8 字节做 sha256，取前 16 位 hex。"""
    text = _normalized(body)
    prefix = HUMAN_LINE_PREFIX.get(anchor_id)
    if prefix:
        text = "\n".join(line for line in text.split("\n") if not line.startswith(prefix))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:DIGEST_HEX]


def legacy_begin(anchor_id: str, comment: str = "md") -> str:
    """不带摘要的旧格式 begin 标记。只用于识别已有文件和给人看的接管指引，写入一律带摘要。"""
    return f"# agent-ready:begin {anchor_id}" if comment == "hash" else f"<!-- agent-ready:begin {anchor_id} -->"


def begin_marker(anchor_id: str, body: str, comment: str = "md") -> str:
    tag = f"agent-ready:begin {anchor_id} sha256:{digest(body, anchor_id)}"
    return f"# {tag}" if comment == "hash" else f"<!-- {tag} -->"


def end_marker(anchor_id: str, comment: str = "md") -> str:
    return f"# agent-ready:end {anchor_id}" if comment == "hash" else f"<!-- agent-ready:end {anchor_id} -->"


def block(anchor_id: str, body: str, comment: str = "md") -> str:
    """完整锚点段落：begin（含当前正文摘要）、正文、end。"""
    return f"{begin_marker(anchor_id, body, comment)}\n{body.strip()}\n{end_marker(anchor_id, comment)}"


def begin_pattern(anchor_id: str, comment: str = "md") -> re.Pattern[str]:
    """同时匹配新旧两种 begin 标记；摘要在命名组 digest 里，旧格式为 None。"""
    if comment == "hash":
        return re.compile(r"# agent-ready:begin " + re.escape(anchor_id) + _DIGEST + _LINE_END)
    return re.compile(r"<!-- agent-ready:begin " + re.escape(anchor_id) + _DIGEST + r" -->")


def _end_pattern(anchor_id: str, comment: str) -> re.Pattern[str]:
    suffix = _LINE_END if comment == "hash" else ""
    return re.compile(re.escape(end_marker(anchor_id, comment)) + suffix)


def has_begin(text: str, anchor_id: str, comment: str = "md") -> bool:
    return begin_pattern(anchor_id, comment).search(text) is not None


def paired(text: str, anchor_id: str, comment: str = "md") -> bool:
    """begin 与 end 严格交替成对。只有 begin、只有 end 或交错时，非贪婪匹配会跨到别处的 end。"""
    markers = sorted([(m.start(), "begin") for m in begin_pattern(anchor_id, comment).finditer(text)]
                     + [(m.start(), "end") for m in _end_pattern(anchor_id, comment).finditer(text)])
    kinds = [kind for _, kind in markers]
    return len(kinds) % 2 == 0 and kinds == ["begin", "end"] * (len(kinds) // 2)


def _block_pattern(anchor_id: str, comment: str) -> re.Pattern[str]:
    return re.compile(begin_pattern(anchor_id, comment).pattern + r"(?P<body>.*?)"
                      + _end_pattern(anchor_id, comment).pattern, re.DOTALL)


@dataclass(frozen=True)
class Block:
    start: int
    end: int
    body: str
    recorded: str | None        # begin 标记里的摘要；旧格式为 None


def blocks(text: str, anchor_id: str, comment: str = "md") -> list[Block]:
    """文件里该 ID 的全部锚点段落；残缺或交错时抛 AnchorError。"""
    if not paired(text, anchor_id, comment):
        raise AnchorError(f"{anchor_id} 的锚点残缺或交错（begin 与 end 未严格成对），"
                          "拒绝改写以免吞掉锚点外内容；请人工修复锚点后重跑。")
    return [Block(match.start(), match.end(), match.group("body"), match.group("digest"))
            for match in _block_pattern(anchor_id, comment).finditer(text)]


def outside(text: str, anchor_id: str, comment: str = "md") -> str:
    """去掉该 ID 的锚点段落，只留人工内容；按锚点外内容判断缺口，避免工具段落自证。"""
    return _block_pattern(anchor_id, comment).sub("", text)


def upsert(existing: str, anchor_id: str, body: str, comment: str = "md") -> str:
    """把 body 写进锚点段落并记下摘要；已有锚点则整段替换，保证幂等。drift 由调用方先判定。"""
    new_block = block(anchor_id, body, comment)
    if has_begin(existing, anchor_id, comment) or _end_pattern(anchor_id, comment).search(existing):
        blocks(existing, anchor_id, comment)                       # 残缺或交错时抛 AnchorError
        return _block_pattern(anchor_id, comment).sub(lambda _: new_block, existing)  # 函数替换：反斜杠不当转义
    separator = "" if existing.endswith("\n\n") or not existing else ("\n" if existing.endswith("\n") else "\n\n")
    return f"{existing}{separator}\n{new_block}\n"


def strip_digests(text: str) -> str:
    """把 begin 标记里的摘要去掉。比较"内容是否过期"时用：摘要是写入元数据，不是内容，
    旧格式仓库升级后正文相同就必须视为一致，不能因为缺摘要被报过期。"""
    return _ANY_DIGEST.sub(lambda match: match.group(1) or match.group(2), text)


@dataclass(frozen=True)
class Drift:
    anchor: str
    comment: str
    recorded: str
    current: str


def _anchor_ids(text: str) -> list[tuple[str, str]]:
    found: dict[tuple[str, str], None] = {}
    for comment, pattern in _ANY_BEGIN.items():
        for match in pattern.finditer(text):
            found.setdefault((match.group("id"), comment), None)
    return list(found)


def drifts(existing: str, planned: str) -> list[Drift]:
    """existing 改写成 planned 时会覆盖掉的人工修改。

    只看计划真的要改正文的锚点：摘要与当前正文一致（工具上次写的）、没有摘要（旧格式，不报）、
    或当前正文恰好等于将要写入的正文（只刷新摘要）都不算 drift。
    """
    found = []
    for anchor_id, comment in _anchor_ids(existing):
        try:
            old = blocks(existing, anchor_id, comment)
        except AnchorError:
            continue                                   # 残缺锚点由写入方自己拒绝，不在这里重复报
        try:
            new = blocks(planned, anchor_id, comment)
        except AnchorError:
            new = []
        for index, item in enumerate(old):
            current = digest(item.body, anchor_id)
            if item.recorded is None or current == item.recorded:
                continue
            if index < len(new) and _normalized(new[index].body) == _normalized(item.body):
                continue
            found.append(Drift(anchor_id, comment, item.recorded, current))
            break
    return found


def restore(planned: str, existing: str, drifted: list[Drift]) -> str:
    """把 planned 里 drift 锚点的段落换回 existing 的原文（含原 begin 标记与摘要），其余改动保留。

    原样换回旧摘要，drift 在人处理之前每次都会被重新报出，而不是被一次写入"洗白"。
    段落无法逐个对应时返回 existing：宁可整份不写，也不猜。
    """
    for item in drifted:
        old = blocks(existing, item.anchor, item.comment)
        try:
            new = blocks(planned, item.anchor, item.comment)
        except AnchorError:
            return existing
        if len(old) != len(new):
            return existing
        for before, after in reversed(list(zip(old, new))):
            planned = planned[:after.start] + existing[before.start:before.end] + planned[after.end:]
    return planned
