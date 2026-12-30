# Agent Friendly Repo Kit 用户入口

本文是随 CLI 和 Skill 分发的离线摘要。完整使用说明以同版本源码仓库的 `docs/ops/user-guide.md` 为准。

CLI 支持 Python >= 3.12。将示例中的 `<Skill目录>` 替换为实际挂载或安装路径，先确认包内入口：

    python -B "<Skill目录>/scripts/repo_kit.py" --version
    python -B "<Skill目录>/scripts/repo_kit.py" --help
    python -B "<Skill目录>/scripts/repo_kit.py" docs --topic start

`afr` 和 `agent-friendly-repo` 是另行安装上游 CLI 后的入口。平台沙箱使用包内脚本。
私有软件源地址由组织提供，本离线帮助不修改全局 pip 配置。依赖 PyYAML 与 jsonschema；离线环境
需要同时准备经过审核的依赖 wheel。CLI 不依赖 Claude、Codex 或 Trae 登录；Python、Git 与目标仓库
工具链由使用者提供。

主要使用方式是在 Claude Code、Codex 或 Trae 中加载 Skill。先在终端进入目标仓库，再直接运行
`python -B "<Skill目录>/scripts/repo_kit.py"`。工具会识别宿主并询问是否安装 Skill；已有目录不会覆盖。
模型、API Key 和 Agent harness 由宿主提供；Skill 理解任务、选择流程，底层确定性操作再调用本地 CLI。

CI、脚本和输出重定向场景不会弹出询问或自动安装，只返回结构化建议。高级用法通过
`python -B "<Skill目录>/scripts/repo_kit.py" install-skill --help` 查看如何选择宿主或目标目录。

## 在 Agent 中调用

    使用 afr-repository Skill，先扫描当前仓库并说明缺口。

部分宿主支持 slash、`$skill-name` 或 Skill 菜单，具体语法随宿主版本变化；以宿主列出的能力为准。
不支持自动发现时，显式要求 Agent 读取已安装的 `SKILL.md` 并调用 CLI。

只运行 CLI 不会自动获得 AI 推理。CLI 不接受 API Key、模型或 Agent harness 参数，不能理解自然语言
或自己选择工作流。

Codex 默认安装到 `.agents/skills/afr-repository/`，Trae 默认安装到
`.trae/skills/afr-repository/`。进入目标仓库启动对应宿主后，先让它读取 `AGENTS.md` 和
`engineering/manifest.yaml`；如果没有自动发现 Skill，再明确要求读取上述目录里的 `SKILL.md`。

## Agent 从哪里开始

Codex 和 Claude Code 会话开始时自动加载的是 `AGENTS.md`，两者都不自动加载 README。AGENTS.md 是路标：
写标准命令、操作边界和去哪里读；README 是人的入口和启动路径，Manifest 给出模块、Owner 和命令，
二者由 Agent 按需读取；需求、决策和交付声明的路径以 Manifest 为准。Claude Code 只在没有
CLAUDE.md 时自动读 AGENTS.md，需要 CLAUDE.md 时写 `@AGENTS.md` 导入；Codex 只加载项目根到当前目录的
AGENTS.md，默认总量上限 32 KiB。细节见 [多 Agent 接入](agent-compatibility.md)。

## 生成内容和职责

- `README.md` 给人看；`AGENTS.md` 是 Agent 的短入口，不复制需求正文。
- `REVIEW.md` 给评审 Agent：什么算 Important、哪些必须报告或不要报告，通用规则只引用 AGENTS.md。
- `engineering/manifest.yaml` 记录模块、Owner、命令、检查范围和对象路径；`TODO.md` 是扫描快照。
- `docs/workitems/active` 写行为和验收，`docs/rules` 写长期规则，`docs/architecture` 写重要决策。
- Design 解释怎样实现，Architecture 描述当前结构，Runbook 说明怎样操作和恢复。
- `specs/deliveries` 连接需求与实现。仅记录模式使用 `record-evidence` 在实际执行时生成 Evidence。

已有仓库不要求搬目录，实际对象位置以 Manifest `sources` 为准。代码变化时先更新行为正本和契约，
按需更新 Design 或 Runbook，报告本次验证结果和未覆盖范围。CLI 能检查结构、显式引用
和声明事实，完整语义一致性仍需 Agent 或 Human 阅读关联原文。

新仓库用 `init`，已有仓库用 `scan` 和 `fix`。`scaffold` 保留旧版 YAML 布局，仅供兼容。
新接入默认即时验证（`live`），无需提交索引或日志。本地按改动范围检查，完整验证优先在远端 CI 执行
`python -B "<Skill目录>/scripts/repo_kit.py" verify --repo . --run-commands`。未执行不能判通过。旧 Manifest 未声明模式或首次接入发现历史索引时沿用 `recorded`。

## CLI 参考

CLI 是 Skill 使用的底层工具，也可用于手工检查、CI 和排障：

    python -B "<Skill目录>/scripts/repo_kit.py" scan --repo /path/to/repo --mode standard --format markdown

在 Agent 交互中说“使用 develop 分支进行检测”或“对这个仓库做基础检测”，或执行：

    python -B "<Skill目录>/scripts/repo_kit.py" scan --repo /path/to/repo --base --format markdown

develop 未指定方案时默认等同 `--base`；完整成熟度检测显式使用 `--maturity`。
`--base` 只使用工具 develop 中独立的
`checklist/agent-base-v0.1.yaml`，不合并两套规则。
基础检测结果标记 `afr-base-v1`，不代表完整成熟度授级，也不能与 `--min-level` 一起使用。

    python -B "<Skill目录>/scripts/repo_kit.py" fix --repo /path/to/repo --mode standard
    python -B "<Skill目录>/scripts/repo_kit.py" fix --repo /path/to/repo --mode standard --apply
    python -B "<Skill目录>/scripts/repo_kit.py" plan-docs --repo /path/to/repo --task "新增行为与设计"
    python -B "<Skill目录>/scripts/repo_kit.py" check-docs --repo /path/to/repo --all --strict

先读目标仓库指令。scan 在所有模式下都不运行项目验证命令。fix fast 默认写入，standard 和 deep 默认预览。deep 下的 fix --apply 和 init 会执行验证。
执行权限与网络权限由宿主管理。不要把 Skill 文字当作批准、提权或发布授权。

## 本地帮助

- [检测与证据](assessment.md)涵盖两套检测、仓库授级和补充评估。
- [文档工作流](document-workflow.md)：七类文档的创建与评估。
- [多 Agent 接入](agent-compatibility.md)：Claude、Codex、Trae 与显式目录安装。
- [分发边界](distribution.md)：产物包含与排除项。
- [渐进接入](adoption.md)：映射已有事实，避免全量迁移。

CLI 的 --help 是命令参数事实源。docs --topic agents/documents/distribution（选择一个 topic）
读取与当前安装版本一致的本地文档，不依赖外部网站。Schema 的 $id 是标识符，不是需要打开的帮助链接。
