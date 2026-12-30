# AI IDE 日常研发工作流

## 一次接入，日常用自然语言

在目标仓库执行（使用本 Skill 的 scripts/repo_kit.py）：

```bash
agent-friendly-repo ide-setup --repo . --agent trae
agent-friendly-repo ide-setup --repo . --agent trae --apply
```

首条预览项目入口内容与冲突，第二条安装自包含 Skill 并增加项目指引。已授权接入任务由 Agent 连续完成。
Trae 使用 `.trae/skills/afr-repository` 与 `.trae/rules/afr-repository.md`；Codex 使用
`.agents/skills/afr-repository` 与 `AGENTS.md`；Claude 使用 `.claude/skills/afr-repository` 与
`CLAUDE.md`。可用 `--skill-path` 和 `--entry` 映射项目已有布局，只接受仓库内路径且拒绝符号链接。
已有相同 Skill 可复用；不同版本报告 conflict，使用新的版本目录再接入。项目入口仅维护 IDE-WORKFLOW
锚点，保留锚点外人工内容；损坏或重复锚点拒绝写入。锚点内被人改过时报告 conflict（anchor_drift），
把内容移到锚点外后重跑，或确认放弃后加 `--force` 覆盖。单文件写入有并发检查，多文件安装不是事务。

配置结果只证明文件已生成；宿主版本、项目规则和 Skill 开关决定是否自动发现。未自动发现时直接说
“读取 `<项目 Skill 路径>/SKILL.md`，然后完成当前任务”。可在支持的宿主显式调用 `$afr-repository`。
Trae IDE 与 TraeX 的发现方式分别以宿主为准，本工具不配置 hooks、MCP、全局权限或模型。

| 日常说法 | Agent 的处理 |
|---|---|
| 帮我给任务 API 加取消能力 | 定位模块/需求/契约，读取 API 设计指南，确认状态竞态与权限，实施并验证 |
| 看看这次改动会影响哪里，先别改 | 输出显式依赖、契约变化、需同步对象和验证计划，保持只读 |
| 接着上次做，先确认资料是否过期 | 重算上下文，与旧 JSON 任务包比较；过期时重新阅读正本 |
| 这次能交接了吗 | 查看当前 Delivery、Evidence、未覆盖验收和缺口，区分实现/验证/发布 |
| 排查任务卡住，并沉淀防复发措施 | recover 选择运行手册和诊断依据；learn 形成负例、复盘和规则候选 |

## 任务包与渐进上下文

```bash
agent-friendly-repo work --repo . --task "新增异步任务 API" --path src --stage plan --format markdown
agent-friendly-repo work --repo . --task "检查接口变更" --since HEAD --stage context
agent-friendly-repo work --repo . --task "续接取消能力" --previous /tmp/task-before.json --stage plan
agent-friendly-repo work --repo . --task "交接取消能力" --stage handoff
```

stage 为 context、plan、handoff、recover、learn，默认 plan；各阶段均提供事实上下文。报告是派生视图，
不新建权威 Task 对象、不执行测试或批准定义。默认只列 12 个来源，`--max-files 1..100` 可调；
source_count/omitted_sources 明示截断，inputs 包含完整选中输入摘要，Agent 仍须读取正本。
来源带 reason：scope、explicit_reference、explicit_dependent、keyword_candidate、stage_candidate。
关键词和阶段候选不能证明相关性，未解析模块和需求列入 unknowns。

显式 --path 限定任务范围；不指定时使用 Git 基线到工作树的实际变更，包含未追踪文件和删除/重命名两端。
--since 只接受可解析 commit，不接受额外 Git 参数。无 Git 时仍能按路径和关键词导航，基线显示未知。
Manifest 模块依赖与文档引用用于影响传播；未引用的代码调用方、跨仓调用方和运行时依赖仍需搜索/评审。

JSON 可用 --output 新建快照，已有文件拒绝覆盖。快照建议保存在仓库外临时目录，避免报告自身成为变更输入。
--previous 只接受符合 workflow-report Schema 的 JSON；比较任务、范围、仓库身份、选择的来源、指令和目录规则摘要，
变化即 stale。current 仅表示这些输入相同，不证明所有仓库内容相同，也不保存授权或自动续跑旧命令。

## 设计与验证如何连接

场景问题与验证维度在 checklist 的 engineering_workflow 中声明，包括 API、异步、权限、迁移与故障。
工具报告 needs_mapping_to_test_or_review，Agent 将适用维度落到实际正反例或评审依据。契约发生变化只标记
needs_review，并列出基线与待同步需求；没有接入真实兼容检查时绝不报告兼容通过。

验证计划只解析 Manifest 的 commands 和可选 workflow.checks，保留必需命令、按 argv 去重；模块 checks、
change_scopes 和 workflow.contract_checks 选择检查。以下为接入形状示例，argv 必须换成目标仓库真实入口：

```yaml
workflow:
  checks:
    contract-test:
      argv: [python3, tests/check_contract.py]
      required: false
      source: tests/check_contract.py
  contract_checks: [contract-test]
```

不存在的检查名或同名 argv 冲突显示 unresolved，不能由名字猜测 shell 命令。本地按模块与 change_scopes 做定向检查。全量验证优先交给远端 CI，只有用户或仓库明确要求时才在本地跑全量。合并前核对当前提交的 required 检查，待运行或未覆盖的项不能算通过。命令实际执行前需读取
项目权限和前置条件，未运行不生成 Evidence。项目声明的宽验证入口仍保留，不以“增量”名义绕过门禁。

## 交接、恢复与持续改进

handoff 复用 trace：只列当前 Delivery，分别提供定义状态、实现、验证、发布、Evidence 状态和未覆盖验收。
证据同时列出路径、实现版本与 active_acceptance；空 active_acceptance 表示该记录当前不承担验收，
已被后续验证替代的失败仍保留。没有当前 Delivery、未解决失败、过期或未知均不能声明交付就绪。evidence_available 只代表关联的验收证据可用，
不能证明任务所有改动均已关联 Requirement，更不是发布许可。

recover 提供运行手册候选和故障问题；Agent 对照环境/版本/信号选择诊断步骤，在既有授权范围内执行。
缺少真实环境或日志时明确未验证，不编造恢复成功。learn 提供复盘字段，使用统一文档入口：

```bash
agent-friendly-repo new-doc troubleshooting --repo . --title "任务超时复盘" --topic retrospective --preview
```

事实与假设分开，记录防复发负例、Owner、复查时间、误报与维护耗时；优先补已有测试和问题，仅当重复出现
且能确定性判定时再建议自动规则。新 Policy 保持 draft，现有规则修改遵循项目评审，不自动提高门禁。
目前没有真实 IDE 会话自动加载、业务生产恢复或研发效率提升的实测结论；试点先测量再决定推广。
