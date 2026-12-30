# Claude、Codex、Trae 接入

CLI 与模型供应商无关。Skill 使用通用 Markdown + YAML frontmatter，所有实际动作调用 Python CLI。
不依赖特定模型工具名称，不安装 hooks/MCP，不修改认证、沙箱、自动审批或全局配置。

## 先区分 CLI 和 Skill

- **CLI 可直接执行确定性操作**：安装包后，在终端运行 `agent-friendly-repo scan/fix/init/...`。CLI
  不内置模型，不接受 API Key、模型或 Agent harness 参数，不能自己完成自然语言理解和语义评审。
- **Skill 需要宿主加载**：先安装到 Claude Code、Codex 或 Trae 能发现的目录，再在 Agent 会话里用
  自然语言或宿主提供的 Skill 命令明确唤醒。模型和 Agent harness 由宿主提供；Skill 负责理解任务，
  确定性动作仍调用 CLI。
- **不是远程服务**：只说包名、但既没有运行 CLI，也没有让宿主加载 Skill，不会自行执行任何操作。
  当前版本也不能通过给 CLI 传 API Key 来启动一个内置 Agent。

| 环境 | 本项目提供的项目级安装预设 | 项目指令入口 |
|---|---|---|
| Claude Code | .claude/skills/afr-repository | AGENTS.md（v2.1.277+ 且无 CLAUDE.md 时自动读取）；已有 CLAUDE.md 时用 `@AGENTS.md` 导入 |
| Codex CLI | .agents/skills/afr-repository | AGENTS.md |
| TraeX CLI | .trae/skills/afr-repository | AGENTS.md |

预设不是所有历史版本或 IDE 的保证。Trae IDE 与 TraeX CLI 的能力不同；不支持 Skill 自动发现时，
直接让 Agent 读取指定 SKILL.md 并调用 CLI。用户级目录、容器挂载和组织定制路径使用 --destination，
不要猜测 HOME 或覆盖已有安装。TraeX 用户级位置通常为 TRAE_HOME/skills。

通常不需要记下面的长命令。进入目标仓库，在对应 Agent 的交互终端直接运行：

    agent-friendly-repo

工具按当前宿主会话、仓库目录、PATH 的顺序识别环境，显示目标位置并等待确认。检测到多个同等级
宿主时让用户选择；目标目录已存在时不覆盖。非交互环境只输出 JSON 建议，不等待输入或写入。

下面的完整命令保留给自动化、无法识别宿主或需要自定义目录的场景：

    agent-friendly-repo install-skill --repo /path/to/repo --agent claude
    agent-friendly-repo install-skill --repo /path/to/repo --agent codex --apply
    agent-friendly-repo install-skill --repo /path/to/repo --agent trae --apply
    agent-friendly-repo install-skill --agent claude --destination /custom/skills/afr-repository --apply

默认仅预览；目标目录必须不存在。升级时使用新目录并按宿主方式切换，工具不覆盖旧 Skill。
安装包包含 scripts、references、模板、Schema、checklist 和 VERSION，可整体移动，无需源码仓库。
使用同一 Python 环境安装 PyYAML/jsonschema；然后可直接调用 Skill 内置 CLI：

    python /path/to/afr-repository/scripts/repo_kit.py --help

## 在 Agent 会话里唤醒

进入目标仓库并启动 Claude Code、Codex 或 Trae 后，推荐使用跨宿主都能理解的自然语言：

    使用 afr-repository Skill，扫描当前仓库并说明缺口。
    使用 afr-repository Skill，把当前仓库改造到 standard，并运行适用验证。

Codex 的完整路径：

    cd /path/to/repo
    agent-friendly-repo
    codex

会话中先说“读取 AGENTS.md 和 engineering/manifest.yaml，再使用 afr-repository Skill 处理任务”。
若 Skill 未出现，指定 `.agents/skills/afr-repository/SKILL.md`。

TraeX CLI 的完整路径：

    cd /path/to/repo
    agent-friendly-repo
    traecli   # 某些安装提供等价的 traex 命令

会话中使用同样的自然语言；未自动发现时指定 `.trae/skills/afr-repository/SKILL.md`。
Trae IDE 与 TraeX CLI 不是同一个运行入口，是否自动发现项目 Skill 以当前产品版本为准。

有些宿主版本会把 Skill 暴露为 `/afr-repository`、`$afr-repository` 或菜单项；这些属于宿主
界面能力，以会话里实际列出的命令为准。本项目不保证所有历史版本都支持同一种显式语法。
如果没有自动发现，直接要求 Agent 读取对应安装路径下的 `SKILL.md`，再调用 CLI：

    读取 .claude/skills/afr-repository/SKILL.md，按其中流程处理当前任务。
    读取 .agents/skills/afr-repository/SKILL.md，按其中流程处理当前任务。
    读取 .trae/skills/afr-repository/SKILL.md，按其中流程处理当前任务。

项目 AGENTS.md 是事实与操作约定的公共入口。提示词使用“读取指定 Skill，先评估任务并遵循目标仓库约定”，
不要求某个宿主专有语法。

## 入口文件怎样被加载

以下规则于 2026-10-14 按官方资料核实，宿主升级后以其文档为准：

| 宿主 | 会话开始时自动加载 | 注意 |
|---|---|---|
| Codex CLI | 从项目根（向上找到 `.git`）到当前目录，每层取第一个存在的 `AGENTS.override.md`、`AGENTS.md` 或配置的备用文件名，按根到当前目录顺序拼接 | 不越过项目根，工作区上级的 AGENTS.md 不加载；项目文档总量默认上限 32 KiB（`project_doc_max_bytes`），超出部分不进入上下文；未信任的项目不加载项目文档 |
| Claude Code | 默认在当前目录及上级都没有 `CLAUDE.md`、`.claude/CLAUDE.md`、`CLAUDE.local.md` 时，读取当前目录及上级的 `AGENTS.md`；子目录的 AGENTS.md 在读取该目录文件时按需加载 | 需要 v2.1.277+；只要存在任一 CLAUDE.md，默认就只读 CLAUDE.md。CLAUDE.md 里用文字要求“先读 AGENTS.md”不会加载它，只有 `@AGENTS.md` 导入会（导入不重复读取，最多递归 4 层） |

两者都不会自动加载 README.md。README 是人的入口和启动路径；AGENTS.md 每次会话都进入上下文，
应保持短小，只做路标，正文按需从 README、Manifest 和正本读取。

`ide-setup --agent claude` 会在 CLAUDE.md 的受管锚点内写入 `@AGENTS.md` 导入（仓库已有 AGENTS.md、
且锚点外没有同样的导入时），避免新建 CLAUDE.md 反而让 Claude Code 停止读取 AGENTS.md。
维护者自己写 CLAUDE.md 时同样使用 `@AGENTS.md`，不要只写一句提醒。

来源：<https://code.claude.com/docs/en/memory>（AGENTS.md 与 @ 导入章节）；Codex
`codex-rs/core/src/agents_md.rs` 与 `codex-rs/core/src/config/mod.rs`（openai/codex main，提交 95273b84fbff）。

## 评审指令 REVIEW.md 怎样被读取

`REVIEW.md` 是给评审 Agent 的仓库级评审指令，不是会话入口，任何宿主都不在会话开始时加载它。
以下于 2026-10-19 按官方资料核实：

- Claude Code Review（GitHub 上的 PR 评审服务）读取根目录 `REVIEW.md`，子目录 `REVIEW.md` 为该路径追加检查；
  同时把 `CLAUDE.md` 当项目上下文。它读 PR 的 base 分支或默认分支上的版本，从不读 PR 自身改动里的
  `REVIEW.md`；降低严重度、排除路径和限制 nit 数量要求文件位于受保护的默认分支。
- 本地 `/code-review` 只读 `CLAUDE.md`，不读 `REVIEW.md`。两处都要生效的规则放 `AGENTS.md`
  （`CLAUDE.md` 用 `@AGENTS.md` 导入），`REVIEW.md` 只放改变评审行为的指令。
- 托管在 GitLab、Codebase 等平台的仓库没有这项服务；评审 Agent 需要在评审前显式读取 `REVIEW.md`。

`CHK-REVIEW-001` 只检查根目录 `REVIEW.md` 同时含“要报告”和“不要报告”两类段落，不检查子目录文件，
也不证明规则与仓库事实相符。

来源：<https://code.claude.com/docs/en/code-review-customize>。

## 兼容性范围

分发测试覆盖三个预设目录、包含空格的路径、移出源码树后的独立调用和不覆盖已有文件。
未自动运行三个产品的真实登录会话，不声称所有宿主版本都已端到端验证。
macOS/Linux 是当前执行验证环境；Windows 推荐 WSL，生成的 shell/Makefile 与 chmod 行为不保证原生 Windows 可用。
飞书导入是可选功能，仅在 --from-lark 时需要 lark-cli 用户身份；它不影响离线本地文档流程。
