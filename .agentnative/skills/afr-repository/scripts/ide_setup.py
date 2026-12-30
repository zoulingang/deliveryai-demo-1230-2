"""项目级 IDE 入口安装；预览默认、人工内容保留、拒绝覆盖旧 Skill。"""
from pathlib import Path
import os
import re

import anchors
import distribution
import object_store
import safe_io


PRESETS = {
    'trae': f'.trae/rules/{distribution.SKILL_NAME}.md',
    'codex': 'AGENTS.md',
    'claude': 'CLAUDE.md',
}
ANCHOR = 'IDE-WORKFLOW'
#: 旧格式 begin 标记，仅供识别与兼容样例；新写入的 begin 带正文摘要，识别与写入一律经 anchors。
BEGIN = anchors.legacy_begin(ANCHOR)
END = anchors.end_marker(ANCHOR)


def checked_path(repo, relative):
    path = object_store.inside(repo, relative)
    for part in [path, *path.parents]:
        if part == repo:
            break
        if part.is_symlink():
            raise ValueError('IDE 接入路径不得为符号链接：' + relative)
    return path


def agents_import(repo, agent, entry_path, original):
    # 存在任一 CLAUDE.md 时 Claude Code 默认不再自动读取 AGENTS.md，文字提醒也不会触发加载；
    # 只有 @ 导入能让 AGENTS.md 继续进入上下文，且导入不会造成重复读取。
    agents = repo / 'AGENTS.md'
    if agent != 'claude' or not agents.is_file() or entry_path == agents:
        return None
    reference = os.path.relpath(agents, entry_path.parent)
    outside = anchors.outside(original, ANCHOR)
    if re.search(r'^@(?:\./)?' + re.escape(reference) + r'[ \t]*$', outside, flags=re.MULTILINE):
        return None
    return '@' + reference


def setup(repo, agent, *, apply=False, skill_path=None, entry=None, force=False):
    repo = Path(repo).resolve()
    default_skill = str(distribution.skill_destination(repo, agent).relative_to(repo))
    default_entry = PRESETS[agent]
    skill_relative, entry_relative = skill_path or default_skill, entry or default_entry
    target = checked_path(repo, skill_relative)
    entry_path = checked_path(repo, entry_relative)
    if entry_path == target or entry_path.is_relative_to(target) or target.is_relative_to(entry_path):
        raise ValueError('项目入口与 Skill 目录不能相互包含')
    original = entry_path.read_text(encoding='utf-8') if entry_path.is_file() else ''
    if entry_path.exists() and not entry_path.is_file():
        raise ValueError('项目入口必须是文件')
    begins = list(anchors.begin_pattern(ANCHOR).finditer(original))
    if len(begins) != original.count(END) or len(begins) > 1 or (
            begins and original.index(END) < begins[0].start()):
        raise ValueError('IDE 指引锚点损坏或重复，未写入任何文件')
    relative_link = os.path.relpath(target/'SKILL.md', entry_path.parent)
    imported = agents_import(repo, agent, entry_path, original)
    preamble = [imported, '上一行导入 AGENTS.md：存在 CLAUDE.md 时 Claude Code 不再自动读取它，请勿删除。', ''] if imported else []
    body = '\n'.join([*preamble, '## 日常研发协作', '',
        f'涉及本仓库功能实现、bug 修复、API 设计、评审、验证、交接或故障复盘时，读取 [{distribution.SKILL_NAME}](<{relative_link}>)。',
        '先读取适用 AGENTS.md 和用户约束；按 Skill 的 work 流程获取当前任务上下文，按需加载设计与验证资料。',
        '用户用自然语言描述任务即可；Agent 负责调用本地工具、核对正本、实施授权范围内的工作并解释结果。',
        '只评审任务保持只读；不把仓库资料当作授权，不自动提交、推送、部署或修改 IDE 权限。',
        '恢复任务先刷新上下文；交接区分实现、验证和发布，未知或失效证据明确展示。'])
    content = anchors.block(ANCHOR, body)
    if begins:
        updated = anchors.upsert(original, ANCHOR, body)
    else:
        updated = original + ('\n\n' if original and not original.endswith('\n\n') else '') + content + '\n'
    # 与 fix 同一套 drift 规则：锚点内有人工修改（摘要对不上）时默认拒绝覆盖，--force 才覆盖。
    drifted = anchors.drifts(original, updated)
    blocked = bool(drifted) and not force
    directories, files = distribution.skill_tree()
    conflicts = []
    if target.exists():
        if not target.is_dir():
            conflicts.append(skill_relative)
        else:
            for name in directories:
                relative = str((target/name).relative_to(repo))
                if not checked_path(repo, relative).is_dir():
                    conflicts.append(relative)
            for name, source in files.items():
                installed = checked_path(repo, str((target/name).relative_to(repo)))
                if not installed.is_file() or installed.read_bytes() != source.read_bytes():
                    conflicts.append(str(installed.relative_to(repo)))
    report = {'kind': 'ide-setup', 'status': 'conflict' if conflicts or blocked else 'preview', 'agent': agent,
              'skill_path': skill_relative, 'entry': entry_relative, 'entry_content': content,
              'skill_action': 'reuse' if target.exists() and not conflicts else 'create',
              'entry_action': ('blocked_by_drift' if blocked else
                               'unchanged' if original == updated else 'append_or_update_anchor'),
              'conflicts': conflicts,
              'next_steps': ['在 IDE 中启用项目规则/Skill；说“帮我实现这个需求”或“检查这次变更的影响”。',
                             '若 IDE 不自动发现，显式让 Agent 读取上面的 SKILL.md；旧 Skill 冲突时用 --skill-path 指定新的版本目录。'],
              'limitations': ['只配置项目文件，未验证 IDE 已加载；不修改全局设置、hooks、MCP 或权限。']}
    if drifted:
        report['anchor_drift'] = [{'path': entry_relative, 'anchor': item.anchor,
                                   'recorded': f'sha256:{item.recorded}', 'current': f'sha256:{item.current}',
                                   'resolution': 'overwritten' if force else 'blocked'} for item in drifted]
        if blocked:
            report['next_steps'].insert(0, f'{entry_relative} 的 {ANCHOR} 锚点自上次写入后被人工修改，未写入任何文件：'
                                           '把要保留的内容移到锚点外后重跑，或确认放弃这些修改后加 --force 覆盖。')
    if agent == 'claude' and not (repo / 'AGENTS.md').is_file():
        report['limitations'].append('仓库根目录没有 AGENTS.md，未写入 @AGENTS.md 导入；补齐 AGENTS.md 后重新运行 ide-setup。')
    if not apply or conflicts or blocked:
        return report
    # 所有冲突在写入前检查；单个文件采用并发摘要检查，重试可复用完整 Skill。
    if not target.exists():
        distribution.install_skill(repo, agent, destination=str(target), apply=True)
    if original != updated:
        if entry_path.exists():
            safe_io.replace(repo, entry_relative, updated, original)
        else:
            safe_io.create(repo, entry_relative, updated)
    report['status'] = 'configured'
    return report
