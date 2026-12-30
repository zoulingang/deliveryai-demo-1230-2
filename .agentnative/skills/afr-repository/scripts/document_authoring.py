"""引导式生成工程对象和普通 Markdown，可选从飞书只读导入。"""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
from datetime import date
from typing import Any, Callable

import authoring
import md_objects
import safe_io
from urllib.parse import unquote, urlsplit

import document_catalog as dc
import object_store
import yaml
import hashlib
import difflib
from fnmatch import fnmatch

DOCUMENT_TYPES = tuple(dc.profiles())
OBJECT_TYPES = {k: v['object_kind'] for k, v in dc.profiles().items() if 'object_kind' in v}
DOC_DIRECTORIES = {k: v['directory'] for k, v in dc.profiles().items() if 'directory' in v}
SECTION_GUIDES = {k: tuple(s['title'] for s in dc.profiles()[k]['sections']) for k in DOC_DIRECTORIES}
PLACEHOLDER = "[待确认]"


class DocumentError(Exception):
    pass


def fetch_lark(source: str) -> str:
    if not shutil.which("lark-cli"):
        raise DocumentError("未找到 lark-cli；请先安装并用用户身份登录")
    argv = ["lark-cli", "docs", "+fetch", "--doc", source, "--doc-format", "markdown",
            "--detail", "simple", "--as", "user", "--format", "json"]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DocumentError(f"读取飞书文档失败：{error}") from error
    raw = result.stdout if result.returncode == 0 else result.stderr
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError as error:
        raise DocumentError("lark-cli 未返回合法 JSON") from error
    if result.returncode != 0 or envelope.get("ok") is not True:
        detail = envelope.get("error") or {}
        message = detail.get("message") or raw.strip()
        hint = detail.get("hint")
        raise DocumentError(f"读取飞书文档失败：{message}" + (f"；{hint}" if hint else ""))
    content = (((envelope.get("data") or {}).get("document") or {}).get("content"))
    if not isinstance(content, str) or not content.strip():
        raise DocumentError("飞书文档没有可导入的 Markdown 内容")
    return content.strip()


def _first_heading(content: str) -> str | None:
    match = re.search(r"(?m)^#\s+(.+?)\s*$", content)
    return match.group(1).strip() if match else None


def _slug(title: str) -> str:
    value = re.sub(r"[^\w]+", "-", title.lower(), flags=re.UNICODE).replace("_", "-").strip("-")
    return value[:64] or "document"


def _ask(prompt: str, current: str | None, input_fn: Callable[[str], str]) -> str:
    if current:
        return current
    value = input_fn(prompt).strip()
    if not value:
        raise DocumentError(f"必填项为空：{prompt.rstrip()}")
    return value


def validate_input(data, schema_name):
    import jsonschema
    schema = json.loads((dc.ROOT / 'schemas' / f'{schema_name}.schema.json').read_text())
    errors = list(jsonschema.Draft202012Validator(schema).iter_errors(data))
    if errors:
        raise DocumentError(f'{schema_name}: {errors[0].message}')


def read_answers(path):
    try:
        data = yaml.safe_load(Path(path).read_text(encoding='utf-8')) if path else {}
    except yaml.YAMLError as error:
        raise DocumentError(f'回答文件 YAML 非法：{error}') from error
    validate_input(data, 'document-answers')
    return data


def _text(value):
    return '\n'.join(value) if isinstance(value, list) else value


def _metadata(content):
    match = md_objects.FRONTMATTER.match(content)
    if not match:
        return {}, content
    meta = yaml.safe_load(match[1])
    if not isinstance(meta, dict):
        raise DocumentError('frontmatter 顶层必须是映射')
    return meta, content[match.end():]


def _render(meta, title, sections):
    return '---\n' + yaml.safe_dump(meta, allow_unicode=True, sort_keys=False).strip() + '\n---\n\n# ' + title + '\n\n' + '\n\n'.join(
        f'## {heading}\n\n{value}' for heading, value in sections) + '\n'


def _body_value(kind, key, value):
    value = _text(value)
    if kind == 'requirement' and key == 'acceptance':
        if re.search(r'(?m)^### AC-', value):
            return value
        return '\n\n'.join(f'### AC-{i:02d} {line.lstrip("-* ")}' for i, line in enumerate(value.splitlines(), 1) if line.strip())
    if kind == 'requirement' and key == 'non_goal':
        return '\n'.join('- ' + line.lstrip('-* ') for line in value.splitlines() if line.strip())
    return value


def _compose(kind, object_id, title, owner, source, imported, answers, options, knowledge_meta=None):
    if kind in OBJECT_TYPES:
        meta, _ = _metadata(authoring.skeleton(OBJECT_TYPES[kind], object_id, owner, title, {}))
        if kind == 'policy':
            meta.update(options.get('policy', {}))
        if kind == 'decision':
            title = f'{object_id}：{title}'
    else:
        meta = {
            **(knowledge_meta or {}),
            'doc_type': kind,
            'title': title,
            'owner': owner,
            'status': 'draft',
            'source': source or 'local-guided',
        }
        if options.get('references'):
            meta['references'] = options['references']
        if options.get('topics'):
            meta['topics'] = list(options['topics'])
    sections = []
    for section in dc.fields(kind, options.get('topics', [])):
        key = section['key']
        sections.append((section['title'], _body_value(kind, key, answers.get(key, PLACEHOLDER))))
    if imported:
        # 原文保留在非规范性独立段落；不把整个原文冒充预期行为或决定。
        quoted = '\n'.join('> ' + line for line in imported.splitlines())
        sections.append(('来源原文（待整理）', quoted))
    if source and kind in OBJECT_TYPES:
        sections.append(('来源', source))
    if options.get('references') and kind in OBJECT_TYPES:
        sections.append(('关联资料', '\n'.join('- ' + ref for ref in options['references'])))
    return _render(meta, title, sections)


def _object_content(kind, object_id, title, owner, source, imported, answers):
    return _compose(kind, object_id, title, owner, source, imported, answers, {})


def _mapped_answers(kind, imported, topics=()):
    answers = {}
    mapped = []
    for section in dc.fields(kind, topics):
        value, line = dc.section_value(imported, section)
        if value:
            answers[section['key']] = value
            mapped.append({'section': section['title'], 'source_line': line, 'method': 'heading_alias'})
    return answers, mapped


def _guided_answers(kind, interactive, imported, input_fn, provided=None, topics=()):
    answers, _ = _mapped_answers(kind, imported, topics)
    answers.update(provided or {})
    if interactive:
        fields = dc.fields(kind, topics)
        for field in fields:
            if not answers.get(field['key']) or PLACEHOLDER in _text(answers[field['key']]):
                answers[field['key']] = input_fn(field['question'] + '（留空保留待确认）：').strip() or PLACEHOLDER
    return answers


def create(repo: Path, manifest: dict, kind: str, title: str | None, scope: str | None,
           from_lark: str | None, interactive: bool, filename_slug: str | None = None,
           input_fn: Callable[[str], str] = input, *, from_file=None, answers_file=None,
           owner=None, topics=(), references=(), preview=False):
    repo = repo.resolve()
    if kind not in DOCUMENT_TYPES:
        raise DocumentError(f'未知文档类型：{kind}')
    if from_file and from_lark:
        raise DocumentError('--from-file 与 --from-lark 不能同时使用')
    if any(t not in dc.catalog()['document_conditions'] for t in topics):
        raise DocumentError('未知条件主题')
    if set(topics) - set(dc.applicable_topics(kind, topics)):
        raise DocumentError('条件主题不适用于该文档类型')
    topics = dc.applicable_topics(kind, topics)
    options = read_answers(answers_file)
    if kind != 'policy' and 'policy' in options:
        raise DocumentError('policy 回答只能用于 Policy 文档')
    imported = fetch_lark(from_lark) if from_lark else Path(from_file).read_text(encoding='utf-8') if from_file else ''
    source = from_lark or (f'local:{Path(from_file).name};sha256:{hashlib.sha256(imported.encode()).hexdigest()}' if from_file else None)
    title = title or _first_heading(imported)
    if interactive:
        title = _ask('标题：', title, input_fn)
        if kind in {'requirement', 'policy'}:
            scope = _ask('ID 范围（例如 ORDER）：', scope, input_fn)
    if not title:
        raise DocumentError('必须提供 --title，或通过引导/来源一级标题提供标题')
    owner = owner or options.get('owner') or authoring.manifest_owner(manifest)
    known = {manifest.get('repository', {}).get('owner'), *(m.get('owner') for m in manifest.get('modules', []))}
    if owner != PLACEHOLDER and owner not in known:
        raise DocumentError(f'Owner 未在 Manifest 解析：{owner}')
    options['topics'] = list(topics)
    options['references'] = list(dict.fromkeys([*options.get('references', []), *references]))
    allowed = {s['key'] for s in dc.fields(kind, topics)}
    unknown = set(options.get('answers', {})) - allowed
    if unknown:
        raise DocumentError('未知回答字段：' + ', '.join(sorted(unknown)))
    answers = _guided_answers(kind, interactive, imported, input_fn, options.get('answers'), topics)
    object_id = None
    if kind in OBJECT_TYPES:
        object_kind = OBJECT_TYPES[kind]
        object_id = authoring.allocate_id(repo, manifest, object_kind, scope)
        directory = authoring.target_dir(repo, manifest, object_kind)
        suffix = '-' + _slug(title) if object_kind == 'adr' else ''
        relative = str((directory / f'{object_id}{suffix}.md').relative_to(repo))
        patterns = manifest.get('sources', {}).get(authoring.SOURCE_KEY[object_kind], [])
        if not any(fnmatch(relative, pattern) for pattern in patterns):
            raise DocumentError('Manifest sources 未纳管目标 Markdown；请先显式映射该目录的 *.md，保留已有 YAML 映射')
    else:
        overrides = manifest.get('documents', {}).get('directories', {})
        directory = overrides.get(kind, DOC_DIRECTORIES[kind])
        stem = _slug(filename_slug or title)
        if filename_slug is None:
            destinations = {
                candidate: overrides.get(candidate, default)
                for candidate, default in DOC_DIRECTORIES.items()
            }
            if sum(destination == directory for destination in destinations.values()) > 1:
                stem = f'{kind}-{stem}'
        relative = str(Path(directory) / f'{stem}.md')
        object_store.inside(repo, relative)
    knowledge_meta = None
    if kind not in OBJECT_TYPES:
        repository_id = re.sub(
            r'[^a-z0-9-]+', '-', str(manifest.get('repository', {}).get('id', 'repository')).lower()
        ).strip('-') or 'repository'
        token = re.sub(r'[^a-z0-9-]+', '-', stem.lower()).strip('-')
        if not token:
            token = hashlib.sha256(title.encode('utf-8')).hexdigest()[:12]
        knowledge_meta = {
            'id': f'{repository_id}.{kind}.{token}',
            'summary': f'{title}：{dc.profiles()[kind]["purpose"]}',
            'type': kind,
            'tags': [kind],
            'related_repos': [],
            'updated': date.today().isoformat(),
        }
    content = _compose(kind, object_id, title, owner, source, imported, answers, options, knowledge_meta)
    if preview:
        status = 'preview'
    else:
        safe_io.create(repo, relative, content)
        status = 'created'
    _, mapped = _mapped_answers(kind, imported, topics)
    result = {'kind': 'new-document', 'status': status, 'document_type': kind, 'path': relative,
              'source': source or 'guided', 'placeholders': content.count(PLACEHOLDER),
              'questions': dc.questions(kind, content, topics), 'mapped': mapped,
              'next_steps': ['评估该文件并补齐缺口', '按类型评审内容；审批由授权 Owner 决定'],
              'limitations': ['标题匹配只搬运章节，不证明来源事实正确；来源原文待 Agent 或人工整理。']}
    if object_id:
        result['id'] = object_id
    if preview:
        result['content'] = content
    return result


def patch_preview(repo, relative, kind, answers_file):
    """只生成补充差异；保留元数据、已有 AC ID 和未指定章节。"""
    path = object_store.inside(repo, relative)
    original = path.read_text(encoding='utf-8')
    meta, _ = _metadata(original)
    if meta.get('doc_type') and meta['doc_type'] != kind:
        raise DocumentError('指定类型与文档 doc_type 不一致')
    prefixes = {'requirement': 'REQ-', 'decision': 'ADR-', 'policy': 'POL-'}
    if kind in prefixes and not str(meta.get('id', '')).startswith(prefixes[kind]):
        raise DocumentError('指定类型与正式对象 ID 不一致')
    data = read_answers(answers_file)
    if set(data) - {'answers'}:
        raise DocumentError('补充预览只接受 answers，不修改审批状态、Owner 或元数据')
    text = original
    topics = dc.declared_topics(kind, meta, original)
    # 兼容原有通用单章节补充；专项多章节主题须显式启用，避免绕过持续评审。
    topics += [t for t, c in dc.catalog()['document_conditions'].items() if 'applies_to' not in c]
    fields = dc.fields(kind, topics)
    for key, value in data.get('answers', {}).items():
        section = next((s for s in fields if s['key'] == key), None)
        if section is None:
            raise DocumentError(f'未知回答字段：{key}')
        old, line = dc.section_value(text, section)
        replacement = _body_value(kind, key, value)
        if kind == 'requirement' and key == 'acceptance' and old:
            before = set(re.findall(r'(?m)^### (AC-[A-Z0-9-]+)', old))
            after = set(re.findall(r'(?m)^### (AC-[A-Z0-9-]+)', replacement))
            if not before <= after:
                raise DocumentError('修改验收条件必须显式保留已有 AC ID；删除或迁移请人工评审')
        if old is None:
            text = text.rstrip() + f'\n\n## {section["title"]}\n\n{replacement}\n'
        else:
            lines = text.splitlines(keepends=True)
            next_heading = next((n for n, value in dc.visible_lines(text) if n > line and value.startswith('## ')), len(lines)+1)
            lines[line:next_heading-1] = ['\n' + replacement + '\n\n']
            text = ''.join(lines)
    return {'kind': 'document-patch', 'status': 'preview', 'path': relative,
            'base_revision': 'sha256:' + hashlib.sha256(original.encode()).hexdigest(),
            'diff': ''.join(difflib.unified_diff(original.splitlines(True), text.splitlines(True), fromfile=relative, tofile=relative)),
            'content': text, 'limitations': ['只提供差异，未写入；应用前核对 base_revision，已有 Evidence 不修改。']}


def check_docs(repo, **kwargs):
    import document_review
    return document_review.check_docs(repo, **kwargs)
