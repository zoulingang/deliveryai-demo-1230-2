"""Offline help and portable Skill export. Never alters host permissions or existing files."""
from pathlib import Path
import os
import shutil
import stat
import tempfile

SKILL = Path(__file__).resolve().parents[1]
ROOT = SKILL if (SKILL/'schemas').is_dir() else SKILL.parents[1]
SKILL_NAME = 'afr-repository'

AGENTS = {
    'claude': {'name': 'Claude Code', 'directory': '.claude/skills', 'executables': ('claude',)},
    'codex': {'name': 'Codex', 'directory': '.agents/skills', 'executables': ('codex',)},
    'trae': {'name': 'Trae / TraeX', 'directory': '.trae/skills', 'executables': ('traecli', 'traex')},
}
ENV_SIGNALS = {
    'claude': ('CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_SESSION_ID'),
    'codex': ('CODEX_CI', 'CODEX_SANDBOX', 'CODEX_THREAD_ID'),
    'trae': ('TRAECLI_CI', 'TRAECLI_SESSION_INBOX', 'TRAECLI_THREAD_ID'),
}


def help_document(topic):
    topics = {'start': 'user-guide.md', 'agents': 'agent-compatibility.md', 'distribution': 'distribution.md',
              'documents': 'document-workflow.md', 'workflow': 'ide-workflow.md'}
    name = topics[topic]
    path = SKILL/'references'/name
    return {'kind': 'help-document', 'status': 'available', 'topic': topic,
            'path': str(path), 'content': path.read_text(encoding='utf-8')}


def skill_tree():
    """Collect the complete Skill tree, rejecting links and special files."""
    directories = [Path('.')]
    files = {}
    for directory in directories:
        for source in sorted((SKILL/directory).iterdir()):
            relative = source.relative_to(SKILL)
            mode = source.lstat().st_mode
            if stat.S_ISDIR(mode):
                directories.append(relative)
            elif stat.S_ISREG(mode):
                files[relative.as_posix()] = source
            else:
                raise ValueError('Skill 目录只支持普通文件和目录：' + relative.as_posix())
    return directories[1:], files


def skill_destination(repo, agent):
    return Path(repo).resolve()/AGENTS[agent]['directory']/SKILL_NAME


def detect_agents(repo, environ=None, path_lookup=None):
    """Detect likely hosts without mutating the repository.

    A live host session is stronger evidence than a project directory, which is
    stronger than an executable merely being available on PATH. Only hosts at
    the strongest observed level are returned so onboarding does not suggest an
    unrelated installed CLI while running inside another host.
    """
    env = os.environ if environ is None else environ
    lookup = shutil.which if path_lookup is None else path_lookup
    repo = Path(repo).resolve()
    evidence = {agent: [] for agent in AGENTS}

    for agent, names in ENV_SIGNALS.items():
        matches = [key for key in names if key in env]
        if matches:
            evidence[agent].append({'priority': 1, 'source': 'environment', 'value': matches[0]})

    for agent, metadata in AGENTS.items():
        directory = repo/Path(metadata['directory']).parts[0]
        if directory.is_dir():
            evidence[agent].append({'priority': 2, 'source': 'repository', 'value': directory.name})
        for executable in metadata['executables']:
            found = lookup(executable)
            if found:
                evidence[agent].append({'priority': 3, 'source': 'path', 'value': executable})
                break

    strongest = min((item['priority'] for items in evidence.values() for item in items), default=None)
    if strongest is None:
        return []
    detected = []
    for agent, metadata in AGENTS.items():
        reasons = [item for item in evidence[agent] if item['priority'] == strongest]
        if reasons:
            target = skill_destination(repo, agent)
            state = ('installed' if (target/'SKILL.md').is_file() else
                     ('conflict' if target.exists() or target.is_symlink() else 'missing'))
            detected.append({'agent': agent, 'name': metadata['name'], 'destination': str(target),
                             'state': state, 'evidence': reasons})
    return detected


def onboard_skill(repo, interactive=False, environ=None, path_lookup=None, prompt=input):
    """Guide first use; prompt only when the caller explicitly says it is interactive."""
    repo = Path(repo).resolve()
    detected = detect_agents(repo, environ=environ, path_lookup=path_lookup)
    report = {'kind': 'skill-onboarding', 'status': 'agent-not-detected',
              'repo': str(repo), 'detected_agents': detected}
    if not detected:
        report['hint'] = ('未识别到正在使用的 Agent 宿主。请在 Claude Code、Codex 或 Trae/TraeX '
                          '的终端会话中重新运行，或使用 install-skill 显式指定宿主。')
        return report

    ready = [item for item in detected if item['state'] == 'installed']
    if ready:
        report.update(status='ready', selected_agent=ready[0]['agent'], destination=ready[0]['destination'],
                      hint=f'Skill 已安装。进入该仓库启动对应 Agent，然后用自然语言要求使用 {SKILL_NAME} Skill。')
        return report
    conflicts = [item for item in detected if item['state'] == 'conflict']
    candidates = [item for item in detected if item['state'] == 'missing']
    if not candidates:
        report.update(status='conflict', conflicts=conflicts,
                      hint='目标目录已存在但不是完整 Skill；工具不会覆盖，请检查目录或显式指定新位置。')
        return report

    report['status'] = 'skill-required'
    report['destinations'] = [item['destination'] for item in candidates]
    report['hint'] = ('请在交互终端运行本 Skill 的 scripts/repo_kit.py 完成安装，'
                      '或使用 install-skill --agent <claude|codex|trae> --apply。')
    if not interactive:
        return report

    if len(candidates) == 1:
        selected = candidates[0]
        answer = prompt(f"当前仓库还没有安装 {SKILL_NAME} Skill。检测到 {selected['name']}，"
                        f"是否安装到 {Path(selected['destination']).relative_to(repo)}/？ [Y/n] ").strip().lower()
        if answer not in {'', 'y', 'yes'}:
            report.update(status='declined', selected_agent=selected['agent'], destination=selected['destination'],
                          hint='已取消，仓库没有变化。')
            return report
    else:
        choices = '；'.join(f"{index}. {item['name']} -> {Path(item['destination']).relative_to(repo)}/"
                           for index, item in enumerate(candidates, 1))
        answer = prompt(f"检测到多个 Agent 宿主：{choices} 请选择要安装的编号（直接回车取消）：").strip()
        if not answer.isdigit() or not 1 <= int(answer) <= len(candidates):
            report.update(status='declined', hint='未选择有效宿主，仓库没有变化。')
            return report
        selected = candidates[int(answer)-1]

    installed = install_skill(repo, selected['agent'], apply=True)
    report.update(status='installed', selected_agent=selected['agent'], destination=installed['destination'],
                  files=installed['files'],
                  hint=f'安装完成。进入该仓库启动对应 Agent，然后用自然语言要求使用 {SKILL_NAME} Skill。')
    return report


def render_onboarding(report):
    """Render the interactive path as short user-facing text."""
    status = report['status']
    if status == 'installed':
        return f"Skill 已安装到 {report['destination']}\n{report['hint']}\n"
    if status == 'ready':
        return f"Skill 已安装：{report['destination']}\n{report['hint']}\n"
    if status in {'declined', 'conflict', 'agent-not-detected'}:
        return report['hint'] + '\n'
    return report.get('hint', '') + '\n'


def install_skill(repo, agent, destination=None, apply=False):
    target = Path(destination).expanduser().absolute() if destination else skill_destination(repo, agent)
    if target.exists() or target.is_symlink():
        raise ValueError('Skill 目标已存在，拒绝覆盖；请另选版本目录：' + str(target))
    if target.resolve().is_relative_to(SKILL):
        raise ValueError('Skill 安装目标不能位于源目录内：' + str(target))
    directories, files = skill_tree()
    report = {'kind': 'skill-install', 'status': 'preview', 'agent': agent, 'destination': str(target),
              'files': sorted(files), 'limitations': ['只安装 Skill 文件，不修改权限、hooks、MCP 或项目指令。',
              'Claude/Codex/Trae 的发现规则取决于宿主版本；可用 --destination 显式指定目录。']}
    if not apply:
        return report
    # Populate a private sibling directory, then exclusively create the destination.
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.afr-skill-', dir=target.parent) as tmp:
        stage = Path(tmp)/'skill'
        stage.mkdir()
        for relative in directories:
            (stage/relative).mkdir()
        for relative, source in files.items():
            if source.is_symlink() or not source.is_file():
                raise ValueError('分发资源缺失或为符号链接：' + relative)
            shutil.copy2(source, stage/relative)
        target.mkdir()  # exclusive; no replacement of an existing installation
        try:
            for child in stage.iterdir():
                shutil.move(str(child), str(target/child.name))
        except Exception:
            # Only remove this invocation's newly created installation.
            shutil.rmtree(target)
            raise
    report['status'] = 'installed'
    return report
