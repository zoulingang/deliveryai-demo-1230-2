"""文档类型、引导问题与检查规则共用的声明式配置。"""
from functools import lru_cache
from pathlib import Path
import re
import yaml

_SKILL = Path(__file__).resolve().parents[1]
ROOT = _SKILL if (_SKILL / 'schemas').is_dir() else _SKILL.parents[1]
CATALOG = ROOT / 'checklist' / 'agent-ready-v0.1.yaml'
WORKFLOW_CATALOG = _SKILL / 'references' / 'maintenance-rules-v0.1.yaml'

@lru_cache(maxsize=4)
def _load(stamp):
    data = yaml.safe_load(CATALOG.read_text(encoding='utf-8'))
    workflow = yaml.safe_load(WORKFLOW_CATALOG.read_text(encoding='utf-8'))['engineering_workflow']
    return {**{key: data[key] for key in ('document_types', 'document_checks', 'document_conditions')},
            'engineering_workflow': workflow}

def catalog():
    return _load((CATALOG.stat().st_mtime_ns, WORKFLOW_CATALOG.stat().st_mtime_ns))

def profiles():
    return catalog()['document_types']

def applicable_topics(kind, topics):
    """只选适用于该体裁的主题；规则及语义由目录声明。"""
    conditions = catalog()['document_conditions']
    return list(dict.fromkeys(t for t in topics if isinstance(t, str) and t in conditions
                             and kind in conditions[t].get('applies_to', profiles())))

def fields(kind, topics=()):
    result = list(profiles()[kind]['sections'])
    for topic in applicable_topics(kind, topics):
        condition = catalog()['document_conditions'][topic]
        result.extend(condition.get('sections', [dict(condition, key=topic)]))
    return result

def review_criteria(kind, topics=()):
    result = list(profiles()[kind]['review'])
    for topic in applicable_topics(kind, topics):
        result.extend(catalog()['document_conditions'][topic].get('review', []))
    return list(dict.fromkeys(result))

def declared_topics(kind, meta, content):
    topics = meta.get('topics', [])
    topics = topics if isinstance(topics, list) else []
    # 旧版正式对象不存 topics；按真实主题标题识别，不靠正文关键词强制纳管。
    if 'object_kind' in profiles().get(kind, {}):
        topics = [*topics, *(t for t in applicable_topics(kind, catalog()['document_conditions'])
                            if section_value(content, catalog()['document_conditions'][t])[0] is not None)]
    return applicable_topics(kind, topics)

def normalize(value):
    return re.sub(r'[\s:：]+', '', value).lower()

def visible_lines(content):
    content = re.sub(r'<!--.*?-->', lambda m: '\n' * m[0].count('\n'), content, flags=re.S)
    fence = None
    for number, line in enumerate(content.splitlines(), 1):
        marker = re.match(r'^\s{0,3}(' + chr(96) + r'{3,}|~{3,})(.*)$', line)
        if marker:
            token, rest = marker.groups()
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence) and not rest.strip():
                fence = None
            continue
        if fence is None:
            yield number, line

def prose_lines(content):
    """排除已闭合的行内代码，保留正文和原始行号；未闭合反引号仍是正文。"""
    visible = dict(visible_lines(content))
    text = '\n'.join(visible.get(number, '') for number in range(1, len(content.splitlines()) + 1))
    runs = list(re.finditer(r'(?<!`)(`+)(?!`)', text))
    pieces, cursor, index = [], 0, 0
    while index < len(runs):
        opening = runs[index]
        prefix = text[:opening.start()]
        if (len(prefix) - len(prefix.rstrip('\\'))) % 2:
            index += 1
            continue
        closing = next((position for position in range(index + 1, len(runs))
                        if runs[position][1] == opening[1]), None)
        if closing is None:
            index += 1
            continue
        between = text[opening.end():runs[closing].start()]
        line_prefix = text[text.rfind('\n', 0, opening.start()) + 1:opening.start()]
        crosses_heading = (re.match(r'^ {0,3}#{1,6}(?:[ \t]|$)', line_prefix) and '\n' in between)
        if crosses_heading or re.search(
                r'\n[ \t]*\n|\n {0,3}#{1,6}(?:[ \t]|$)|\n {0,3}(?:=+|-+)[ \t]*(?:\n|$)',
                between):
            index += 1
            continue
        end = runs[closing].end()
        pieces.extend((text[cursor:opening.start()],
                       re.sub(r'[^\n]', ' ', text[opening.start():end])))
        cursor, index = end, closing + 1
    pieces.append(text[cursor:])
    for number, line in enumerate(''.join(pieces).splitlines(), 1):
        if number in visible:
            yield number, line

def sections(content):
    result = {}
    active = None
    headings = {n for n, line in visible_lines(content) if re.match(r'^##\s+\S', line)}
    for number, line in enumerate(content.splitlines(), 1):
        if number in headings:
            active = normalize(re.sub(r'^##\s+', '', line))
            result.setdefault(active, []).append({'line': number, 'body': []})
        elif active:
            result[active][-1]['body'].append(line)
    return result

def section_value(content, section):
    parsed = sections(content)
    for name in [section['title'], *section.get('aliases', [])]:
        entries = parsed.get(normalize(name))
        if entries:
            return '\n'.join(entries[0]['body']).strip(), entries[0]['line']
    return None, 1

def questions(kind, content='', topics=()):
    found = []
    for section in fields(kind, topics):
        value, line = section_value(content, section)
        placeholder = any('[待确认]' in line and not line.lstrip().startswith('>')
                          for _, line in prose_lines(value or ''))
        if not value or placeholder:
            found.append({'key': section['key'], 'section': section['title'], 'question': section['question'],
                          'line': line, 'resolution': 'owner_input'})
    return found
