"""通过元数据目录、章节大纲和有界正文渐进读取仓库知识。"""
from datetime import date
import os
from pathlib import Path
import re

import document_authoring
import document_review
import md_objects
import object_store
import yaml


class KnowledgeError(ValueError):
    """知识目录或读取请求不合法。"""


NATIVE_TEXT_FIELDS = ('id', 'title', 'summary', 'type', 'status', 'updated')
NATIVE_LIST_FIELDS = ('tags', 'related_repos')
NATIVE_STATUSES = {'draft', 'active', 'archived'}


class MetadataLoader(yaml.SafeLoader):
    """按 ECS 契约保留日期字符串并拒绝重复 YAML key。"""


MetadataLoader.yaml_implicit_resolvers = {
    key: [(tag, pattern) for tag, pattern in rules if tag != 'tag:yaml.org,2002:timestamp']
    for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _unique_mapping(loader, node):
    loader.flatten_mapping(node)
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise KnowledgeError('YAML key 必须是字符串')
        if key in result:
            raise KnowledgeError(f'重复 YAML key：{key}')
        result[key] = loader.construct_object(value_node, deep=True)
    return result


MetadataLoader.add_constructor('tag:yaml.org,2002:map', _unique_mapping)


def _frontmatter(content, source):
    match = md_objects.FRONTMATTER.match(content)
    if not match:
        raise KnowledgeError(f'{source}: 缺少 YAML frontmatter')
    try:
        meta = yaml.load(match.group(1), Loader=MetadataLoader)
    except (yaml.YAMLError, KnowledgeError) as error:
        raise KnowledgeError(f'{source}: frontmatter 非法：{error}') from error
    if not isinstance(meta, dict):
        raise KnowledgeError(f'{source}: frontmatter 顶层必须是映射')
    return meta, content[match.end():]


def _summary(kind, meta, body):
    value = meta.get('summary')
    if isinstance(value, str) and value.strip():
        return value.strip()
    for field in ('behavior', 'rule', 'decision', 'rationale'):
        value = meta.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()[:240]
    if kind in {'requirement', 'policy', 'decision'}:
        fields = {
            'requirement': ('预期行为', '行为', 'behavior', 'expected behavior'),
            'policy': ('规则', 'rule'),
            'decision': ('决策', 'decision', '背景', 'context'),
        }
        parsed = document_authoring.dc.sections(body)
        for title in fields[kind]:
            entries = parsed.get(document_authoring.dc.normalize(title), [])
            if entries:
                text = ' '.join(line.strip() for line in entries[0]['body'] if line.strip())
                if text:
                    return text[:240]
    for line in body.splitlines():
        text = line.strip()
        if text and not text.startswith(('#', '>', '-', '*', '```', '~~~')):
            return text[:240]
    return ''


def _string_list(meta, field, source):
    value = meta.get(field, [])
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise KnowledgeError(f'{source}: {field} 必须是非空字符串列表')
    return value


def _native_kind(meta, source):
    """识别 ECS 风格的仓库知识元数据，不把普通散文误当成受管文档。"""
    if 'type' not in meta:
        return None
    for field in NATIVE_TEXT_FIELDS:
        value = meta.get(field)
        if field == 'updated' and isinstance(value, date):
            value = value.isoformat()
            meta[field] = value
        if not isinstance(value, str) or not value.strip():
            raise KnowledgeError(f'{source}: {field} 必须是非空字符串')
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', meta['id']):
        raise KnowledgeError(f'{source}: id 格式非法')
    if meta['status'] not in NATIVE_STATUSES:
        raise KnowledgeError(f'{source}: status 必须是 draft、active 或 archived')
    try:
        if date.fromisoformat(meta['updated']).isoformat() != meta['updated']:
            raise ValueError
    except ValueError as error:
        raise KnowledgeError(f'{source}: updated 必须使用 YYYY-MM-DD') from error
    for field in NATIVE_LIST_FIELDS:
        if field not in meta:
            raise KnowledgeError(f'{source}: 缺少必填字段 {field}')
        _string_list(meta, field, source)
    for field in ('related', 'sources'):
        if field in meta:
            _string_list(meta, field, source)
    return meta['type']


def _owned_markdown(repo):
    """发现当前仓库拥有的 Markdown，隔离嵌套 Git 根和目录 symlink。"""
    candidates = set()
    excluded = {'.git', '.local', '.superpowers', '__pycache__', 'build', 'dist', 'node_modules', '.venv'}
    for directory, children, names in os.walk(repo, followlinks=False):
        here = Path(directory)
        children[:] = sorted(
            name for name in children
            if name not in excluded
            and not (here / name).is_symlink()
            and not (here / name / '.git').exists()
        )
        candidates.update(here / name for name in names if name.endswith('.md'))
    # 与 ECS 一致：项目 Skill 可以通过仓库内 symlink 指向固定版本。
    candidates.update((repo / 'skills').glob('*/SKILL.md'))
    return {
        candidate.relative_to(repo).as_posix(): candidate
        for candidate in sorted(candidates, key=lambda path: path.relative_to(repo).as_posix())
    }


def _document_entry(path, doc):
    if doc['markdown']:
        meta, body = _frontmatter(doc['content'], path)
    else:
        meta, body = doc['meta'], doc['content']
    kind = doc['kind']
    title = meta.get('title') or md_objects.title_of(body)
    identifier = meta.get('id')
    updated = meta.get('updated')
    if isinstance(updated, date):
        updated = updated.isoformat()
    if not isinstance(title, str) or not title.strip():
        raise KnowledgeError(f'{path}: 缺少文档标题')
    if identifier is not None and (not isinstance(identifier, str) or not identifier.strip()):
        raise KnowledgeError(f'{path}: id 必须是非空字符串')
    return {
        'key': identifier or path,
        'id': identifier,
        'title': title.strip(),
        'summary': _summary(kind, meta, body),
        'type': kind,
        'status': meta.get('status'),
        'owner': meta.get('owner'),
        'updated': updated,
        'tags': _string_list(meta, 'tags', path),
        'related_repos': _string_list(meta, 'related_repos', path),
        'related': _string_list(meta, 'related', path),
        'sources': _string_list(meta, 'sources', path),
        'path': path,
        '_body': body,
    }


def _skill_entries(repo, owned):
    """按 ECS 语义适配任意层级 SKILL.md，同时遵守仓库发现边界。"""
    result = []
    for relative, candidate in owned.items():
        if candidate.name != 'SKILL.md':
            continue
        path = object_store.inside(repo, relative)
        if not path.is_file():
            continue
        content = path.read_text(encoding='utf-8')
        meta, body = _frontmatter(content, relative)
        for field in ('name', 'description'):
            if not isinstance(meta.get(field), str) or not meta[field].strip():
                raise KnowledgeError(f'{relative}: 缺少 Skill {field}')
        name = meta['name'].strip()
        result.append({
            'key': f'skill.{name}',
            'id': f'skill.{name}',
            'title': name,
            'summary': meta['description'].strip(),
            'type': 'skill',
            'status': meta.get('status', 'active'),
            'owner': meta.get('owner'),
            'tags': _string_list(meta, 'tags', relative),
            'related_repos': _string_list(meta, 'related_repos', relative),
            'path': relative,
            '_body': body,
        })
    return result


def catalog(repo):
    """发现正式对象、ECS Front Matter、受管文档和 Skill，不读取嵌套仓库。"""
    repo = Path(repo).resolve()
    manifest = document_review.manifest_for(repo)
    docs = document_review.discover(repo, manifest)
    owned = _owned_markdown(repo)
    entries = []
    skipped = {'unmanaged': 0, 'invalid': 0}
    errors = []
    for path, doc in docs.items():
        if doc['markdown'] and path not in owned and not doc['object']:
            continue
        if doc['error']:
            skipped['invalid'] += 1
            errors.append(f'{path}: {doc["error"]}')
        elif not doc['kind']:
            try:
                if not md_objects.FRONTMATTER.match(doc['content']):
                    skipped['unmanaged'] += 1
                    continue
                doc['meta'], _ = _frontmatter(doc['content'], path)
                doc['kind'] = _native_kind(doc['meta'], path)
                if doc['kind']:
                    entries.append(_document_entry(path, doc))
                else:
                    skipped['unmanaged'] += 1
            except (KnowledgeError, OSError, UnicodeError):
                skipped['invalid'] += 1
        else:
            try:
                entries.append(_document_entry(path, doc))
            except (KnowledgeError, OSError, UnicodeError) as error:
                skipped['invalid'] += 1
                errors.append(str(error))
    discovered = set(docs)
    skill_paths = {path for path, candidate in owned.items() if candidate.name == 'SKILL.md'}
    for path, candidate in owned.items():
        if path in discovered or path in skill_paths:
            continue
        try:
            content = object_store.inside(repo, path).read_text(encoding='utf-8')
            if not md_objects.FRONTMATTER.match(content):
                skipped['unmanaged'] += 1
                continue
            meta, _ = _frontmatter(content, path)
            kind = _native_kind(meta, path)
            if kind:
                entries.append(_document_entry(path, {
                    'markdown': True, 'content': content, 'meta': meta, 'kind': kind,
                }))
            else:
                skipped['unmanaged'] += 1
        except (KnowledgeError, OSError, UnicodeError):
            skipped['invalid'] += 1
    try:
        entries.extend(_skill_entries(repo, owned))
    except (KnowledgeError, OSError, UnicodeError) as error:
        skipped['invalid'] += 1
        errors.append(str(error))
    identities = {}
    for entry in entries:
        for identity in {entry['key'], entry['path']}:
            if identity in identities and identities[identity] != entry['path']:
                errors.append(f'{entry["path"]}: 重复知识标识 {identity}，已用于 {identities[identity]}')
            identities[identity] = entry['path']
    if errors:
        raise KnowledgeError('\n'.join(errors))
    entries.sort(key=lambda item: item['path'])
    return entries, skipped


def check(repo):
    """严格校验仓库自有 Markdown，复现 ECS docs:check 的交付门禁。"""
    repo = Path(repo).resolve()
    entries, skipped = catalog(repo)
    owned = _owned_markdown(repo)
    skill_paths = {path for path, candidate in owned.items() if candidate.name == 'SKILL.md'}
    entry_paths = {entry['path'] for entry in entries}
    errors = []
    for path, candidate in owned.items():
        if path in skill_paths or not path.startswith('docs/'):
            continue
        try:
            content = object_store.inside(repo, path).read_text(encoding='utf-8')
            sample_kind = next((
                kind for prefix, kind in (
                    ('REQ-', 'requirement'), ('POL-', 'policy'), ('ADR-', 'adr')
                )
                if '/samples/' in path and candidate.name.startswith(prefix)
            ), None)
            if sample_kind:
                md_objects.parse(content, sample_kind, path)
                continue
            if not md_objects.FRONTMATTER.match(content):
                errors.append(f'{path}: 缺少 YAML frontmatter')
                continue
            meta, body = _frontmatter(content, path)
            if not body.strip():
                errors.append(f'{path}: 缺少 Markdown 正文')
            # 正式对象和 Manifest 受管文档由 document_review 校验；其余文档严格使用 ECS 契约。
            if path not in entry_paths and not _native_kind(meta, path):
                errors.append(f'{path}: Front Matter 不符合 ECS 八字段契约或受管文档契约')
        except (KnowledgeError, OSError, UnicodeError) as error:
            errors.append(str(error))
    ids = {entry['id'] for entry in entries if entry['id']}
    for entry in entries:
        for related in entry.get('related', []):
            if related not in ids:
                errors.append(f'{entry["path"]}: related 引用了未知知识标识 {related}')
    if errors:
        raise KnowledgeError('\n'.join(errors))
    return {
        'kind': 'knowledge-check',
        'status': 'ok',
        'documents': len(entries),
        'skipped': skipped,
    }


def headings(content):
    """读取 ATX/Setext 标题及正文范围，忽略代码围栏中的伪标题。"""
    rows = []
    offset = 0
    fence = None
    paragraph = []
    for line in content.splitlines(keepends=True):
        plain = line.rstrip('\r\n')
        marker = re.match(r'^ {0,3}(`{3,}|~{3,})(.*)$', plain)
        if fence:
            paragraph = []
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence) and not marker[2].strip():
                fence = None
        elif marker:
            fence = marker[1]
            paragraph = []
        else:
            match = re.match(r'^ {0,3}(#{1,6})\s+(.+?)\s*$', plain)
            if match:
                rows.append({'number': len(rows) + 1, 'level': len(match[1]),
                             'title': re.sub(r'\s+#+\s*$', '', match[2]), 'start': offset})
                paragraph = []
            elif re.fullmatch(r' {0,3}(=+|-+)[ \t]*', plain):
                if paragraph:
                    rows.append({'number': len(rows) + 1, 'level': 1 if plain.lstrip().startswith('=') else 2,
                                 'title': ' '.join(text.strip() for _, text in paragraph),
                                 'start': paragraph[0][0]})
                paragraph = []
            elif not plain.strip() or re.match(r'^( {4}|\t)|^ {0,3}(>|[-+*] |\d+[.)] )', line):
                paragraph = []
            else:
                paragraph.append((offset, plain))
        offset += len(line)
    for index, row in enumerate(rows):
        row['end'] = next((other['start'] for other in rows[index + 1:]
                           if other['level'] <= row['level']), len(content))
    return rows


def _page(items, offset, limit):
    if offset < 0 or offset > len(items):
        raise KnowledgeError('offset 超出所选内容范围')
    end = min(offset + limit, len(items))
    return items[offset:end], {
        'total': len(items),
        'offset': offset,
        'next_offset': end if end < len(items) else None,
        'has_more': end < len(items),
    }


def _public(entry):
    return {key: value for key, value in entry.items() if not key.startswith('_')}


def _select(entries, identity):
    matches = [entry for entry in entries if identity in {entry['key'], entry['id'], entry['path']}]
    if len(matches) != 1:
        raise KnowledgeError('document 必须唯一匹配知识 key、ID 或仓库相对路径')
    return matches[0]


def run(repo, action, *, query='', tags=(), related_repos=(), types=(), statuses=(),
        document=None, section=None, offset=0, limit=20):
    if action == 'check':
        return check(repo)
    entries, skipped = catalog(repo)
    if action == 'list':
        selected = [
            entry for entry in entries
            if all(tag in entry['tags'] for tag in tags)
            and all(name in entry['related_repos'] for name in related_repos)
            and (not types or entry['type'] in types)
            and (not statuses or entry['status'] in statuses)
            and (not query or query.casefold() in ' '.join([
                entry['key'], entry['title'], entry['summary'], *entry['tags'], *entry['related_repos'],
            ]).casefold())
        ]
        page, paging = _page(selected, offset, limit)
        return {'kind': 'knowledge-list', 'status': 'ok', 'items': [_public(item) for item in page],
                **paging, 'skipped': skipped}
    entry = _select(entries, document)
    outline = headings(entry['_body'])
    if action == 'outline':
        page, paging = _page(outline, offset, limit)
        return {'kind': 'knowledge-outline', 'status': 'ok', 'document': _public(entry),
                'sections': page, **paging, 'skipped': skipped}
    content = entry['_body']
    if section:
        matches = ([row for row in outline if row['number'] == int(section)] if section.isdecimal()
                   else [row for row in outline if row['title'] == section])
        if len(matches) != 1:
            raise KnowledgeError('section 必须唯一匹配大纲标题或编号')
        content = content[matches[0]['start']:matches[0]['end']]
    page, paging = _page(content, offset, limit)
    return {'kind': 'knowledge-read', 'status': 'ok', 'document': _public(entry),
            'content': page, **paging, 'skipped': skipped}
