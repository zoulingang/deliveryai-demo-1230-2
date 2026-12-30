"""AGENTS 内容分析：目录定义语义；报告证据、缺项与静态检查边界。绝不执行文档命令。"""
from functools import lru_cache
from pathlib import Path
import json
import re
import shlex
from urllib.parse import unquote, urlsplit
import yaml

import anchors

_SKILL = Path(__file__).resolve().parents[1]
_ROOT = _SKILL if (_SKILL / 'schemas').is_dir() else _SKILL.parents[1]
CATALOG = _SKILL / 'references' / 'maintenance-rules-v0.1.yaml'
TICK = chr(96)
LIMITS = ['只检查根目录入口文件（AGENTS.md，链接与命令事实另含 README.md），不推断子目录指令继承。',
          '自然语言只匹配明确措辞；不证明含义无冲突或业务规范完整。',
          '命令不执行；复杂 shell、动态 Makefile、外部链接和链接锚点不作有效性证明。']


@lru_cache(maxsize=4)
def _rules(stamp):
    return yaml.safe_load(CATALOG.read_text())['agent_content']


def rules(check_id):
    return _rules(CATALOG.stat().st_mtime_ns)[check_id]


@lru_cache(maxsize=4)
def _entry(stamp):
    return yaml.safe_load(CATALOG.read_text())['entry']


def entry_rules():
    """入口文件范围、上下文预算与易变数据特征，语义全部在检查目录。"""
    return _entry(CATALOG.stat().st_mtime_ns)


def outside(content, check_id):
    # 新旧两种 begin 标记（带不带摘要）都要认，否则升级后工具段落会被当成人工内容自证。
    return anchors.outside(content, check_id)


def visible(content):
    # 注释和标题不能单独充当指令证据，保留行号。
    content = re.sub(r'<!--.*?-->', lambda m: '\n' * m[0].count('\n'), content, flags=re.S)
    return [(n, line) for n, line in enumerate(content.splitlines(), 1)
            if line.strip() and not line.lstrip().startswith('#') and '[待确认]' not in line]


def command_spans(content):
    fenced = False
    for number, line in visible(content):
        stripped = line.strip()
        if stripped.startswith((TICK * 3, '~~~')):
            fenced = not fenced
            continue
        if fenced or line.startswith('    '):
            yield number, stripped.removeprefix('$ ')
        else:
            for match in re.finditer(TICK + r'([^' + TICK + r'\n]+)' + TICK, line):
                yield number, match[1]


def tokens(command):
    try:
        return shlex.split(command, comments=True)
    except ValueError:
        return []


def commands(content, bound):
    spans = [(n, tokens(s)) for n, s in command_spans(content)]
    items = []
    for name, entry in bound.items():
        argv = entry['argv']
        hits = [n for n, words in spans if words == argv]
        items.append({'id': name, 'state': 'satisfied' if hits else 'missing',
                      'expected': shlex.join(argv), 'source': entry.get('source', entry.get('origin', 'unknown')),
                      'lines': hits})
    return items


#: 规则 `when` 引用的仓库事实；事实为空时该要素不适用，不要求也不补充。
FACT_SOURCES = {'contracts': 'detect_contracts', 'migrations': 'detect_migrations',
                'generated': 'detect_generated', 'submodules': 'detect_submodules'}


def repo_facts(repo, keys):
    import commands_detect
    return {key: (getattr(commands_detect, FACT_SOURCES[key])(repo) if repo else []) for key in keys}


def applicable_rules(check_id, repo, facts=None):
    listed = rules(check_id)
    facts = facts if facts is not None else repo_facts(repo, {r['when'] for r in listed if r.get('when')})
    return [r for r in listed if not r.get('when') or facts.get(r['when'])]


def aspects(content, check_id, manifest='', target=None, repo=None):
    lines = visible(content)
    # 日志约定必须在引用日志的同一段落/章节中，不能借用其他章节的通用验证要求。
    if check_id == 'CHK-ENTRY-006' and target:
        section_lines = []
        sections = re.split(r'(?m)(?=^#{1,6} )', content)
        offset = 0
        for section in sections:
            if target['path'] in section:
                section_lines.extend((n + offset, line) for n, line in visible(section))
            offset += section.count('\n')
        lines = section_lines
    items = []
    for rule in applicable_rules(check_id, repo):
        patterns = rule['patterns']
        if rule['id'] == 'navigation':
            hits = [n for n, line in lines if manifest and manifest in line
                    and repo and (repo / manifest).is_file()]
        elif rule['id'] == 'ci_reference':
            # 每个 CI 配置都要被点名（或其目录被点名）才算覆盖；只引用一部分仍算缺失。
            hits = [n for n, line in lines if ci_covered(line, repo)]
            if ci_uncovered(lines, repo):
                hits = []
        elif rule['id'] == 'destination':
            hits = [n for n, line in lines if target and target['path'] in line and
                    re.search(r'更新|记录|新增|写入|update|record|add|write', line, re.I)]
        else:
            hits = [n for n, line in lines if any(re.search(p, line, re.I) for p in patterns)]
        items.append({'id': rule['id'], 'label': rule['label'],
                      'state': 'satisfied' if hits else 'missing', 'lines': hits})
    return items


def _ci_mentions(path):
    # 根目录文件只能按全名引用；目录下的文件也接受目录或 glob 引用，如 `.codebase/pipelines/`、
    # `.codebase/pipelines/*.yaml`。目录后紧跟文件名的是另一个文件的引用，不算覆盖整个目录。
    parent = str(Path(path).parent)
    patterns = [re.escape(path) + r'(?![\w.-])']
    if parent != '.':
        patterns.append(re.escape(parent + '/') + r'(?![\w.-])')
    return patterns


def ci_covered(line, repo):
    import commands_detect
    covered = []
    for name in (commands_detect.detect_ci_files(repo) if repo else []):
        if not any(re.search(m, line) for m in _ci_mentions(name)):
            continue
        try:
            gates = commands_detect.detect_ci_gates(repo, name)
        except Exception:  # 解析错误由 detector 单独报告为 unknown
            continue
        if all(re.search(r'(?<![\w.-])' + re.escape(key) + r'(?![\w.-])', line) for key in gates):
            covered.append(name)
    return covered


def ci_uncovered(lines, repo):
    import commands_detect
    covered = {f for _, line in lines for f in ci_covered(line, repo)}
    return [f for f in (commands_detect.detect_ci_files(repo) if repo else []) if f not in covered]


def _ci_list(content, repo):
    import commands_detect
    rendered = []
    for name in ci_uncovered(visible(content), repo):
        try:
            gates = commands_detect.detect_ci_gates(repo, name)
        except Exception:  # 不能把未知门禁补成已知事实
            continue
        rendered.append(TICK + name + TICK + (f"（门禁见 {'、'.join(TICK + key + TICK for key in gates)}）" if gates else ""))
    return '、'.join(rendered)


def supplement(content, check_id, manifest='', target=None, repo=None):
    import change_log
    items = aspects(outside(content, check_id), check_id, manifest, target, repo)
    missing = {i['id'] for i in items if i['state'] == 'missing'}
    values = {'manifest': manifest or 'Manifest（入口尚未识别，需确认）',
              'destination': change_log.instructions(target).splitlines()[2] if target else '',
              'ci': _ci_list(outside(content, check_id), repo) if 'ci_reference' in missing else ''}
    # 条件事实和补充文案里引用的事实（如 {submodules}）都从仓库取，只取用得到的。
    listed = rules(check_id)
    wanted = {r['when'] for r in listed if r.get('when')}
    wanted |= {key for r in listed for key in re.findall(r'\{(\w+)\}', r['supplement']) if key in FACT_SOURCES}
    facts = repo_facts(repo, wanted)
    values.update({key: '、'.join(TICK + item + TICK for item in value) for key, value in facts.items()})
    return '\n'.join('- ' + r['supplement'].format(**values)
                     for r in applicable_rules(check_id, repo, facts) if r['id'] in missing)


def _path_pattern(path):
    # `pkg` 匹配 `pkg/api/`、`pkg/**`，不匹配 `pkgx` 或 `internal/pkg-util`。
    return r'(?<![\w.-])' + re.escape(path.strip('/')) + r'(?![\w.-])'


def routes(content, modules, repo):
    """按 Manifest modules 检查入口是否给出改动路径到阅读资料的路由。

    根模块（`.`）没有可路由的路径，跳过；登记的 docs 不存在时报 stale，补全无法修复它。
    """
    import object_store
    lines = visible(content)
    items = []
    for module in modules or []:
        if not isinstance(module, dict):
            continue
        path = str(module.get('path', '')).strip()
        if path.strip('./') == '':
            continue
        docs = [str(doc) for doc in module.get('docs') or []]
        hits = [n for n, line in lines if re.search(_path_pattern(path), line)]
        absent = []
        for doc in docs:
            try:
                if not object_store.inside(repo, doc).is_file():
                    absent.append(doc)
            except ValueError:
                absent.append(doc)
        unreferenced = [doc for doc in docs if not any(re.search(_path_pattern(path), line) and doc in line
                                                        for _, line in lines)]
        state = 'stale' if absent else ('satisfied' if hits and not unreferenced else 'missing')
        items.append({'id': str(module.get('id', path)), 'path': path, 'docs': docs, 'state': state,
                      'lines': hits, 'absent_docs': absent, 'unreferenced_docs': unreferenced})
    return items


def facts(content, repo, name='AGENTS.md'):
    import commands_detect
    findings = []
    unchecked = []
    pending = commands_detect.uninitialized_submodules(repo)
    # 明确 Markdown 本地链接；绝不将 URL 或仓库外路径作为本地事实。
    for n, line in visible(content):
        for match in re.finditer(r'\[[^\]]+\]\(([^)]+)\)', line):
            link = match[1].strip().strip('<>')
            parsed = urlsplit(link)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            relative = unquote(parsed.path)
            path = (repo / relative).resolve()
            if not path.is_relative_to(repo.resolve()):
                findings.append({'state': 'conflict', 'line': n, 'value': link, 'source': name, 'hint': '链接超出仓库范围，请确认入口。'})
            elif not path.exists() and any(relative == m or relative.startswith(m.rstrip('/') + '/') for m in pending):
                unchecked.append({'line': n, 'value': link, 'reason': '指向未初始化的子模块，初始化后才能确认'})
            elif not path.exists():
                findings.append({'state': 'stale', 'line': n, 'value': link, 'source': relative, 'hint': '本地链接目标不存在，请替换为真实入口。'})
    makefile = next((repo / name for name in ('Makefile', 'makefile', 'GNUmakefile') if (repo / name).is_file()), None)
    make_text = makefile.read_text() if makefile else ''
    dynamic = bool(re.search(r'(?m)^\s*(?:-?include|sinclude)|\$|%', make_text))
    targets = set()
    for match in re.finditer(r'^([^\s#][^:=\n]*):(?![=])', make_text, re.M):
        targets.update(match[1].split())
    package = repo / 'package.json'
    try:
        scripts = json.loads(package.read_text()).get('scripts', {}) if package.is_file() else {}
    except (ValueError, OSError):
        scripts = None
    for n, command in command_spans(content):
        words = tokens(command)
        if not words:
            continue
        source = ''
        invalid = False
        if words[0] == 'make':
            if len(words) < 2 or any(re.search(r'[^\w.-]', w) or w.startswith('-') for w in words[1:]):
                unchecked.append({'line': n, 'value': command, 'reason': '复杂 make 调用需人工确认'})
                continue
            source = makefile.name if makefile else 'Makefile'
            missing = set(words[1:]) - targets
            if missing and dynamic:
                unchecked.append({'line': n, 'value': command, 'reason': '动态或包含外部规则的 Makefile'})
                continue
            invalid = bool(missing)
        elif words[:2] == ['npm', 'run'] and len(words) == 3:
            source = 'package.json:scripts'
            invalid = scripts is not None and words[2] not in scripts
            if scripts is None:
                unchecked.append({'line': n, 'value': command, 'reason': 'package.json 无法解析'})
        elif len(words) > 1 or words[0].startswith('./'):
            unchecked.append({'line': n, 'value': command, 'reason': '不在静态命令验证范围'})
        if invalid:
            findings.append({'state': 'stale', 'line': n, 'value': command, 'source': source,
                             'hint': '目标或脚本不存在；对照 Manifest 和命令源修正，工具不会改写人工段落。'})
    return findings, unchecked


REVIEW_LIMITS = ['只认根目录评审指令文件的 Markdown 标题（# 开头）；子目录 REVIEW.md 与加粗小标题不识别。',
                 '标题措辞匹配只说明段落存在，不证明规则与本仓库事实相符。',
                 '读取的是工作区；Claude Code Review 用 base 分支或默认分支上的版本，未合入的修改对评审尚未生效。']


@lru_cache(maxsize=4)
def _review(stamp):
    return yaml.safe_load(CATALOG.read_text())['review']


def review_rules():
    """评审指令的文件名与段落识别规则（CHK-REVIEW-001），语义全部在检查目录。"""
    return _review(CATALOG.stat().st_mtime_ns)


def headed_sections(content):
    """按 ATX 标题切分 Markdown，返回 [(行号, 标题文字, 正文有效行数)]。

    正文到下一个同级或更高级标题为止，子标题下的内容也计入父段落；代码块里的 `#` 不是标题。
    注释、空行和含 [待确认] 的行不算正文：只剩标题或占位的段落不能当作评审指令。
    """
    lines = re.sub(r'<!--.*?-->', lambda m: '\n' * m[0].count('\n'), content, flags=re.S).splitlines()
    headings, fenced = [], False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith((TICK * 3, '~~~')):
            fenced = not fenced
            continue
        match = None if fenced else re.match(r'^ {0,3}(#{1,6})\s+(.+?)(?:\s+#+)?\s*$', line)
        if match:
            headings.append((index, len(match[1]), match[2]))
    heading_rows = {index for index, _, _ in headings}
    sections = []
    for position, (index, level, title) in enumerate(headings):
        end = next((other for other, other_level, _ in headings[position + 1:] if other_level <= level), len(lines))
        body = [line for number, line in enumerate(lines[index + 1:end], index + 1)
                if line.strip() and number not in heading_rows and '[待确认]' not in line]
        sections.append((index + 1, title, len(body)))
    return sections


def review_sections(content):
    """逐类报告评审指令段落：satisfied 有标题且有正文，empty 只有标题，missing 没有对应标题。"""
    sections = headed_sections(content)
    items = []
    for rule in review_rules()['sections']:
        matched = [(n, size) for n, title, size in sections
                   if any(re.search(p, title, re.I) for p in rule['patterns'])]
        filled = [n for n, size in matched if size]
        state = 'satisfied' if filled else ('empty' if matched else 'missing')
        items.append({'id': rule['id'], 'label': rule['label'], 'example': rule['example'], 'state': state,
                      'lines': filled or [n for n, _ in matched]})
    return items
