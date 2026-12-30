"""启动排查：从 README 及其链接资料还原 Agent 能照做的启动路径，按需在临时 clone 中排演。

静态排查只读仓库；排演只在调用方显式要求时执行，且只在临时 clone 里运行仓库声明的命令。
依赖信号只读环境模板的变量名，绝不读取或输出变量值。
"""
from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import tempfile
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

import agents_content
import commands_detect
import execution

PROVIDES = ("compose", "container", "fake", "command", "external")
STARTABLE = {"compose", "container", "command"}
TAIL_LINES = 20
LIMITS = [
    "启动路径只从 README 及其一跳本地 Markdown 链接中按命令和文件名匹配，不证明说明完整或无歧义。",
    "依赖信号来自环境模板变量名、compose 文件和测试容器依赖，属启发式；没有信号不代表没有外部依赖。",
]
REHEARSAL_LIMITS = [
    "排演 clone 的是已提交的 HEAD，工作区未提交改动不在其中。",
    "排演沿用当前机器的工具链、全局缓存与环境变量；bootstrap 可能写入全局环境，冷缓存耗时可能更长。",
    "失败输出只截取末尾并做启发式脱敏，不替代专业密钥扫描。",
]


@lru_cache(maxsize=4)
def _catalog(stamp):
    return yaml.safe_load(agents_content.CATALOG.read_text())['startup']


def catalog():
    return _catalog(agents_content.CATALOG.stat().st_mtime_ns)


def settings(manifest, commands):
    """预算与首次反馈命令。显式声明优先；未声明时有 smoke 用 smoke，否则用 test。"""
    manifest = manifest or {}
    declared = manifest.get('startup')
    declared = declared if isinstance(declared, dict) else {}
    named = {**(manifest.get('workflow', {}).get('checks') or {}), **(manifest.get('commands') or {}), **commands}
    name = declared.get('first_feedback') or ('smoke' if (named.get('smoke') or {}).get('argv') else 'test')
    services = [s for s in declared.get('services') or [] if isinstance(s, dict) and s.get('id')]
    bootstrap = list((commands.get('bootstrap') or {}).get('argv') or [])
    # Manifest 明确声明无需安装（如纯标准库）时跳过这一步，而不是当作缺失。
    source = str(((manifest.get('commands') or {}).get('bootstrap') or {}).get('source') or '')
    # 每步上限：命令条目声明了 timeout_seconds 就用它，否则由排演的 --timeout 决定（None）。
    step_timeouts = {'bootstrap': execution.command_timeout(commands.get('bootstrap'), None),
                     'first_feedback': execution.command_timeout(named.get(name), None)}
    return {'budget_seconds': int(declared.get('budget_seconds') or catalog()['budget_seconds']),
            'first_feedback': {'name': name, 'argv': list((named.get(name) or {}).get('argv') or [])},
            'bootstrap': bootstrap, 'bootstrap_applicable': bool(bootstrap) or not source.startswith('not-applicable'),
            'services': services, 'step_timeouts': step_timeouts}


def readme_path(repo):
    return next((name for name in catalog()['readme'] if (repo / name).is_file()), None)


def documents(repo, exclude_anchor=None):
    """README 与它一跳链接到的仓库内 Markdown；Agent 照着 README 能读到的就是这些。

    exclude_anchor 用于补全：只按锚点外的人工内容判断缺口，避免工具段落自证。
    """
    readme = readme_path(repo)
    if readme is None:
        return []
    content = (repo / readme).read_text(encoding='utf-8', errors='replace')
    found = {readme: agents_content.outside(content, exclude_anchor) if exclude_anchor else content}
    root = repo.resolve()
    for link in re.findall(r'\]\(([^)\s]+)', found[readme]):
        parsed = urlsplit(link)
        if parsed.scheme or parsed.netloc or not parsed.path.endswith('.md'):
            continue
        target = (repo / unquote(parsed.path)).resolve()
        try:
            relative = target.relative_to(root).as_posix()
        except ValueError:
            continue
        if target.is_file() and relative not in found:
            found[relative] = target.read_text(encoding='utf-8', errors='replace')
    return list(found.items())


def env_templates(repo):
    return [name for name in catalog()['env_templates'] if (repo / name).is_file()]


def compose_files(repo):
    patterns = catalog()['compose_files']
    return [name for name in commands_detect.repo_files(repo)
            if any(commands_detect.glob_regex(pattern).match(name) for pattern in patterns)]


def dependencies(repo, manifest, commands=None):
    """依赖信号（需要什么）与提供方式（怎么拉起或替身）。只取变量名，不读值。"""
    data = catalog()
    keys = re.compile(data['service_keys'], re.I)
    needs = []
    for name in env_templates(repo):
        for line in (repo / name).read_text(encoding='utf-8', errors='replace').splitlines():
            key = line.split('=', 1)[0].strip().removeprefix('export ').strip()
            if '=' in line and not line.lstrip().startswith('#') and keys.match(key):
                needs.append(f'{name}:{key}')
    providers = [f'compose:{name}' for name in compose_files(repo)]
    for name in data['container_manifests']:
        text = (repo / name).read_text(encoding='utf-8', errors='replace') if (repo / name).is_file() else ''
        if any(marker in text.lower() for marker in data['container_markers']):
            providers.append(f'container:{name}')
    services = settings(manifest, commands or {})['services']
    problems = []
    for service in services:
        provide = service.get('provide')
        if provide not in PROVIDES:
            problems.append(f"{service['id']}：provide 必须是 {'/'.join(PROVIDES)}")
        elif provide == 'external':
            problems.append(f"{service['id']}：依赖共享环境，没有一键拉起或替身")
        elif provide in STARTABLE and not service.get('argv'):
            problems.append(f"{service['id']}：声明为 {provide} 但没有拉起命令 argv")
        else:
            providers.append(f"{provide}:{service['id']}")
    return {'needs': sorted(set(needs)), 'providers': providers, 'problems': problems,
            'declared': [s['id'] for s in services]}


def plan(repo, manifest, commands, exclude_anchor=None):
    """静态排查：按 clone → 子模块 → 环境 → 依赖服务 → bootstrap → 首次反馈 的顺序还原启动路径。"""
    repo = Path(repo)
    config = settings(manifest, commands)
    sources = documents(repo, exclude_anchor)
    spans = [(path, number, agents_content.tokens(text), text)
             for path, content in sources for number, text in agents_content.command_spans(content)]
    lines = [(path, number, line) for path, content in sources for number, line in agents_content.visible(content)]

    def by_argv(argv):
        # 带额外参数也算覆盖（`uv sync --dev` 覆盖 `uv sync`）；按词比较，`make test-x` 不算 `make test`。
        return [f'{path}:{n}' for path, n, words, _ in spans if argv and words[:len(argv)] == argv]

    def by_text(pattern):
        return [f'{path}:{n}' for path, n, line in lines if re.search(pattern, line, re.I)]

    steps = []

    def add(step_id, label, hits, expected, missing_reason, state=None):
        state = state or ('satisfied' if hits else 'missing')
        steps.append({'id': step_id, 'label': label, 'expected': expected, 'found_in': hits, 'state': state,
                      'reason': '' if state == 'satisfied' else missing_reason})

    if commands_detect.detect_submodules(repo):
        in_bootstrap = re.search(r'submodule\s+update[^\n]*--init', shlex.join(config['bootstrap']))
        add('submodules', '初始化子模块', ['bootstrap'] if in_bootstrap else by_text(r'submodule\s+update[^\n]*--init|--recurse-submodules'),
            'git submodule update --init --recursive', '有子模块，但 README 没写初始化步骤')
    for name in env_templates(repo):
        add('env', '准备环境变量', by_text(re.escape(name)), f'从 {name} 复制出本地环境文件',
            f'存在 {name}，但 README 没说明如何使用')
    declared_compose = set()
    for service in config['services']:
        argv = list(service.get('argv') or [])
        declared_compose.update(a for a in argv if a in compose_files(repo))
        if service.get('provide') == 'fake':
            add(f"service:{service['id']}", f"依赖服务 {service['id']}", ['manifest'], '使用替身，无需拉起', '', 'satisfied')
        elif argv:
            add(f"service:{service['id']}", f"拉起依赖服务 {service['id']}", by_argv(argv),
                shlex.join(argv), 'Manifest 声明了拉起命令，但 README 没有写出')
        else:
            add(f"service:{service['id']}", f"依赖服务 {service['id']}", by_text(re.escape(service['id'])),
                f"说明 {service['id']} 从哪里来", 'README 没有说明这个依赖服务从哪里来')
    for name in compose_files(repo):
        if name not in declared_compose and not config['services']:
            add(f'compose:{name}', '拉起依赖服务', by_text(re.escape(name) + r'|compose\s+up'),
                f'docker compose -f {name} up -d', f'存在 {name}，但 README 没写如何拉起')
    if config['bootstrap_applicable']:
        add('bootstrap', '安装依赖', by_argv(config['bootstrap']), shlex.join(config['bootstrap']) or 'bootstrap',
            'README 没有写出 bootstrap 命令' if config['bootstrap'] else 'Manifest 未绑定 bootstrap 命令')
    feedback = config['first_feedback']
    add('first_feedback', '首次反馈', by_argv(feedback['argv']), shlex.join(feedback['argv']) or feedback['name'],
        f"README 没有写出首次反馈命令（{feedback['name']}）" if feedback['argv']
        else f"首次反馈命令 {feedback['name']} 未绑定 argv")
    missing = [step for step in steps if step['state'] == 'missing']
    return {'status': 'gaps' if missing or not sources else 'discoverable',
            'budget_seconds': config['budget_seconds'], 'first_feedback': feedback,
            'sources': [path for path, _ in sources], 'steps': steps,
            'dependencies': dependencies(repo, manifest, commands)}


def quick_start(repo, manifest, commands):
    """补全用的快速启动步骤，只从 Manifest 与仓库事实派生；未绑定的命令不写占位。"""
    config = settings(manifest, commands)
    code = lambda argv: '`' + shlex.join(argv) + '`'
    steps = []
    if commands_detect.detect_submodules(repo):
        steps.append('初始化子模块：`git submodule update --init --recursive`')
    templates = env_templates(repo)
    if templates:
        steps.append(f'准备环境变量：`cp {templates[0]} .env`，再按需填写本地值')
    for service in config['services']:
        if service.get('provide') == 'fake':
            steps.append(f"依赖服务 {service['id']} 使用替身，无需拉起")
        elif service.get('argv'):
            steps.append(f"拉起依赖服务 {service['id']}：{code(service['argv'])}")
        else:
            steps.append(f"依赖服务 {service['id']} 来自共享环境，需要先准备好；应改为一键拉起或替身")
    if not config['services']:
        steps += [f'拉起依赖服务：`docker compose -f {name} up -d`' for name in compose_files(repo)]
    if config['bootstrap']:
        steps.append(f"安装依赖：{code(config['bootstrap'])}")
    if config['first_feedback']['argv']:
        steps.append(f"首次反馈：{code(config['first_feedback']['argv'])}")
    return '\n'.join(['## 快速启动', '', f"拉下仓库后按顺序执行，目标是 {config['budget_seconds']} 秒内拿到首次反馈。", '',
                      *[f'{index}. {step}' for index, step in enumerate(steps, 1)]])


def _tail(result):
    text = (result.get('stdout') or '') + (result.get('stderr') or '')
    text = '\n'.join(text.splitlines()[-TAIL_LINES:])[-2000:]
    text = re.sub(r'(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*[=:]\s*)\S+', r'\1***', text)
    return re.sub(r'://[^/\s:@]+:[^/\s@]+@', '://***@', text)


def rehearse(repo, manifest, commands, timeout=900, keep=False):
    """在临时 clone 中照启动路径真跑一遍：逐步计时，第一处失败即停，最后执行声明的停止命令。"""
    repo = Path(repo).resolve()
    config = settings(manifest, commands)
    head = subprocess.run(['git', '-C', str(repo), 'rev-parse', '--verify', 'HEAD'], capture_output=True, text=True, check=False)
    if head.returncode:
        raise ValueError('排演需要至少一个提交的 Git 仓库：' + head.stderr.strip())
    required = [(config['first_feedback']['name'], config['first_feedback']['argv'])]
    if config['bootstrap_applicable']:
        required.insert(0, ('bootstrap', config['bootstrap']))
    missing = [name for name, argv in required if not argv]
    if missing:
        return {'state': 'blocked', 'reason': '未绑定命令：' + '、'.join(missing), 'steps': [],
                'total_seconds': 0, 'budget_seconds': config['budget_seconds'], 'workspace': None,
                'limitations': REHEARSAL_LIMITS}
    workspace = Path(tempfile.mkdtemp(prefix='afr-startup-'))
    clone = workspace / 'clone'
    records, started, failure = [], time.monotonic(), None

    def run(step_id, argv, cwd):
        limit = config['step_timeouts'].get(step_id) or timeout
        result = execution.run(cwd, argv, timeout=limit)
        record = {'id': step_id, 'argv': argv, 'status': result['status'], 'exit_code': result.get('exit_code'),
                  'duration_seconds': result['duration_seconds']}
        if result['status'] != 'passed':
            record['output_tail'] = _tail(result)
        records.append(record)
        return result['status'] == 'passed'

    started_services = []
    try:
        plan_steps = [('clone', ['git', 'clone', '--quiet', '--no-hardlinks', str(repo), str(clone)], workspace)]
        if (repo / '.gitmodules').is_file():
            plan_steps.append(('submodules', ['git', 'submodule', 'update', '--init', '--recursive'], clone))
        for step_id, argv, cwd in plan_steps:
            if not run(step_id, argv, cwd):
                failure = step_id
                break
        if failure is None:
            for name in env_templates(clone):
                target = clone / '.env'
                if not target.exists():
                    shutil.copyfile(clone / name, target)
                records.append({'id': 'env', 'argv': ['copy', name, '.env'], 'status': 'passed',
                                'exit_code': 0, 'duration_seconds': 0})
                break
            for service in config['services']:
                if service.get('provide') in STARTABLE and service.get('argv'):
                    if not run(f"service:{service['id']}", list(service['argv']), clone):
                        failure = f"service:{service['id']}"
                        break
                    started_services.append(service)
        if failure is None:
            for step_id, argv in (('bootstrap', config['bootstrap']), ('first_feedback', config['first_feedback']['argv'])):
                if not argv:
                    continue                  # 只有声明为不适用的 bootstrap 会走到这里
                if not run(step_id, argv, clone):
                    failure = step_id
                    break
        total = round(time.monotonic() - started, 3)
    finally:
        for service in reversed(started_services):
            if service.get('stop_argv'):
                run(f"stop:{service['id']}", list(service['stop_argv']), clone)
        if not keep:
            shutil.rmtree(workspace, ignore_errors=True)
    state = 'failed' if failure else ('over_budget' if total > config['budget_seconds'] else 'passed')
    return {'state': state, 'reason': f'卡在 {failure}' if failure else '', 'steps': records,
            'total_seconds': total, 'budget_seconds': config['budget_seconds'],
            'workspace': str(workspace) if keep else None, 'limitations': REHEARSAL_LIMITS}


def report(repo, manifest, commands, run=False, timeout=900, keep=False):
    repo = Path(repo).resolve()
    result = plan(repo, manifest, commands)
    result['rehearsal'] = rehearse(repo, manifest, commands, timeout, keep) if run else {'state': 'not_run'}
    hints = [f"{step['label']}：{step['reason']}" for step in result['steps'] if step['state'] == 'missing']
    if result['dependencies']['needs'] and not result['dependencies']['providers']:
        hints.append('检测到依赖服务信号，但没有一键拉起方式或替身：' + '、'.join(result['dependencies']['needs']))
    hints += result['dependencies']['problems']
    if not result['sources']:
        hints.insert(0, '没有 README，Agent 无从得知如何启动')
    rehearsal = result['rehearsal']
    if rehearsal['state'] == 'over_budget':
        hints.append(f"排演超出预算：{rehearsal['total_seconds']} 秒 > {rehearsal['budget_seconds']} 秒")
    elif rehearsal['state'] in {'failed', 'blocked'}:
        hints.append(f"排演{'失败' if rehearsal['state'] == 'failed' else '无法开始'}：{rehearsal['reason']}")
    result.update({'kind': 'startup-report', 'next_steps': hints, 'limitations': LIMITS})
    return result


def render_markdown(result):
    marks = {'satisfied': '找到', 'missing': '缺失'}
    lines = [f"# 启动排查：{Path(result.get('repo') or '.').name}", '',
             f"- 静态结论：**{'可照做' if result['status'] == 'discoverable' else '有缺口'}**",
             f"- 预算：{result['budget_seconds']} 秒；首次反馈：`{shlex.join(result['first_feedback']['argv']) or result['first_feedback']['name']}`",
             f"- 读取的资料：{'、'.join(f'`{s}`' for s in result['sources']) or '无'}", '',
             '## 启动路径', '', '| 步骤 | 状态 | 期望 | 位置或原因 |', '|---|---|---|---|']
    for step in result['steps']:
        where = '、'.join(step['found_in']) if step['found_in'] else step['reason']
        lines.append(f"| {step['label']} | {marks[step['state']]} | `{step['expected']}` | {where} |")
    deps = result['dependencies']
    lines += ['', '## 依赖服务', '', f"- 信号：{'、'.join(deps['needs']) or '无'}",
              f"- 拉起或替身：{'、'.join(deps['providers']) or '无'}"]
    lines += [f'- 问题：{problem}' for problem in deps['problems']]
    rehearsal = result['rehearsal']
    lines += ['', '## 排演', '']
    if rehearsal['state'] == 'not_run':
        lines.append('未排演。加 `--run` 在临时 clone 中真实执行并计时。')
    else:
        lines += [f"结论：**{rehearsal['state']}**，总耗时 {rehearsal['total_seconds']} 秒 / 预算 {rehearsal['budget_seconds']} 秒。"
                  + (f" {rehearsal['reason']}" if rehearsal['reason'] else ''), '',
                  '| 步骤 | 结果 | 耗时（秒） |', '|---|---|---|']
        lines += [f"| `{step['id']}` | {step['status']} | {step['duration_seconds']} |" for step in rehearsal['steps']]
        for step in rehearsal['steps']:
            if step.get('output_tail'):
                lines += ['', f"`{step['id']}` 输出末尾：", '', '```text', step['output_tail'], '```']
    if result['next_steps']:
        lines += ['', '## 下一步', ''] + [f'- {hint}' for hint in result['next_steps']]
    lines += ['', '## 限制', ''] + [f'- {item}' for item in result['limitations'] + rehearsal.get('limitations', [])]
    return '\n'.join(lines) + '\n'
