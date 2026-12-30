# Git-native Engineering 仓库改造

把仓库建设为自描述、自约束、自验证、可追踪、可被 Agent 操作的工程事实控制面。中文优先；稳定 ID、
Schema 字段和枚举值使用英文。

## 运行与兼容性

先读 [用户入口](user-guide.md) 和 [多 Agent 接入](agent-compatibility.md)。
优先调用已安装的 agent-friendly-repo；未加入 PATH 时使用当前 Skill 的 scripts/repo_kit.py。
通过 install-skill 复制完整 Skill 目录，其中包含 Schema 和 checklist 资源。
Claude、Codex、Trae 共用同一流程，遵守宿主权限与仓库指令；不要求专有工具名或自动授权。
CLI docs 提供当前版本离线帮助，--help 是参数事实源。

## 工作流

文档创建、导入、补充或评估任务先读 [document-workflow.md](document-workflow.md)，按文档流程完成；
仓库接入与改造任务完整读取 [production-adoption-checklist.md](production-adoption-checklist.md)。

API 设计和接口契约任务同时读取 [api-design.md](api-design.md)，用 `design --topic api`
及适用的 async/credentials/streaming 主题完成问题引导与逐项评审。优先引用项目契约正本和网关规范，
接入真实验证入口；不要把通用章节完整、Schema 样例通过或语义评审等同于服务实现正确。

先判断请求意图：

- 用户明确要求“改造、接入、实现、加进去、落地”时，视为已授权修改目标仓库。默认创建独立本地分支，
  连续完成审计、实施和验证；不得在只读审计后停下来等待重复确认。
- 用户明确要求“只评审、只分析、先讨论、先别改”时保持只读，只交付审计和文件级方案。
- 写入授权不包含提交、推送、创建远程 PR/MR、上传 Evidence 或发布；这些动作仍需用户明确要求。

新建仓库时用 `init`，不要先建空目录再 `fix`：

```bash
python3 <Skill目录>/scripts/repo_kit.py init --repo <空目录> --name <项目名> \
  --stack go|python|node --owner <可解析的 Owner> --mode deep
```

`init` 只在空目录创建，非空直接拒绝。Owner 必须由用户给出，工具不替人决定谁负责。
创建后自动补全并扫描，汇报时以扫描出的等级为准，不得声称「已合规」。

改造已有仓库时：

1. 读取目标仓库最近的 `AGENTS.md`、README、CI、Owner 规则、构建发布入口和现有工程约定。
2. 检查工作区和当前分支。工作区干净且当前不是本任务分支时，创建语义清晰的独立本地分支；已有
   用户改动时必须保留，不得为了建分支清理、覆盖或混入无关改动。
3. 运行只读扫描，拿到等级和逐项结论：

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py scan --repo <仓库> --mode standard --format markdown
   ```

   默认使用基础检测 `scan --base`。用户要求完整成熟度时使用 `scan --maturity`。
   对远程试点清单逐仓调用 `scan --remote <Git地址>`，仅将明确给出的分支传给 `--branch`。没有手动分支时由 Kit 读取业务仓配置或选择默认分支，不由批量脚本预填默认分支。
   基础扫描后用 `check-scan` 对账原始 JSON 和同次基线，发布前按[可靠性检查](assessment.md#基础扫描可靠性检查)处理待复核项。
   配置 profile、解释等级或定位证据缺口时，按需查阅[检测与证据](assessment.md)。
   模式不切换检测方案，deep scan 也不执行项目验证命令。

4. 解决影响需求语义、兼容性或权限的冲突；需要 Owner 决策时不得猜测。未知项不阻止安全的基础接入，
   但必须显式记录为 `draft`、`unknown`、`unmanaged` 或未解析状态。

5. 预览补全计划（含 diff）：

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py fix --repo <仓库> --mode standard
   ```

6. 实施。`fast` 默认直接写（只做 create 和幂等 append）；`standard` 和 `deep` 会 patch 已有
   文件，必须显式 `--apply`。可以用 `--only CHK-xxx` 只应用其中几项。

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py fix --repo <仓库> --mode standard --apply
   ```

   `fix` 不会无条件创建 `engineering/`：仓库已有等价目录时映射既有位置，`engineering/` 被
   源码占用时换名。报告里的 `path_conflicts` 必须如实转述。

7. 需要新建工程对象时用 `new`，不要手抄模板——它会分配稳定 ID 并写入维护契约头：

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py new requirement --repo <仓库> --title "..." --scope <业务段>
   ```

   需要从零引导或从飞书文档形成草稿时用统一文档入口：

   ```bash
   agent-friendly-repo new-doc requirement --repo . --interactive
   agent-friendly-repo new-doc decision --repo . --from-lark "<Docx/Wiki URL 或 token>"
   agent-friendly-repo new-doc design --repo . --from-lark "<URL>" --slug design-name
   agent-friendly-repo check-docs --repo .
   ```

   `requirement`、`decision`、`policy` 是受 Schema 校验的工程对象；`design`、`runbook`、`guide`、
   `troubleshooting` 是普通 Markdown。飞书导入只用用户身份读取 Markdown，保留来源；不得把导入内容
   自动批准为 accepted，无法确认的正式字段保留 `[待确认]`。

   改变外部可观察行为时同步 Requirement；优先更新已有对象。修复偏离已有需求的 bug 引用原需求，
   纯重构说明不改变行为及依据；不要以 bug 标签跳过行为定义。

8. 即时模式运行 `verify --run-commands`，不提交索引或日志。仅记录模式需要验证证据时用 `record-evidence`，**不要手写 Evidence**：

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py record-evidence --repo <仓库> --delivery <DLV-ID> -- <验证命令>
   ```

   它在验证真正发生时生成证据，四个 sha256 全部当场算出。没有执行就没有证据。
   任何情况下都不得事后改写已有 Evidence 的 `spec_revision` 或 `subject_revision`。Evidence Schema 用
   `x-afr-immutable` 标注全部执行事实字段，verify 对照首次添加该文件的提交检查，改写报
   `evidence-immutable-changed`；需要新结论就重新记录，用 `supersedes` 取代旧证据。

9. 先检查工程对象，再运行必需命令：

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py verify --repo <仓库> --run-commands
   ```

10. 用追溯视图核对结论：

   ```bash
   python3 <Skill目录>/scripts/repo_kit.py trace --repo <仓库> --requirement <REQ-ID>
   ```

11. 汇报分支、实际文件变更、权威来源、三个交付维度、Evidence 状态、未知项、例外和实际命令。
    `incomplete`、`stale`、
    `unknown`、`unmanaged` 不得表述为完成。

## 强制规则

- Git 保存权威工程定义，记录模式另保存 Evidence 索引；聊天和会议结论必须回写。
- Spec 与行为变更同生命周期；明确范围、非目标和已知缺口。
- Requirement、Policy、ADR 和 Evidence 使用稳定且不复用的 ID。
- Agent 可以起草，但不能自行批准 Requirement、架构决定、发布风险或 Waiver。
- 自动规则使用可直接执行的 argv；人工规则指定 Reviewer 和评审要点。
- Evidence 绑定当前 Requirement 内容摘要和实现版本；无法判断适用性时保守为 `stale` 或 `unknown`。
- `scan`、`verify`、`trace` 默认只读；`fix` 的 `create` 排他创建绝不覆盖，`append` 只动
  `agent-ready` 锚点段落，锚点外的人工内容永不触碰。改造请求授权仓库内写入，但未经明确要求
  不提交、推送、上传、创建远程 PR/MR 或发布。
- 带 `agent-ready` 锚点的段落归工具重算；begin 标记记下正文摘要，锚点内被人改过时 fix 拒绝覆盖该锚点、
  报为人工处置（同文件其他锚点照常更新）。要保留就移到锚点外，确认放弃才用 `fix --force`；Agent 不得
  为了让 fix 通过而擅自加 `--force`。每个生成文件在文件内部声明自己由谁维护，照着那个契约判断。
- 非 UTF-8 或混用换行的已有文件计划阶段即转人工处置，不改写，其余文件照常补全。
- fix 写入前整体预检，任一前置条件不满足一个字节都不写；写入中途失败时报告 status 为 failed，
  applied 只列已写入文件，write_failures 给出失败路径与原因，按报告核对后重跑。
- `engineering/TODO.md` 带扫描指纹，过期会被检出；AGENTS.md 只放指向它的稳定状态段，不复制等级、计数和指纹。不得按过期待办汇报状态，汇报前重新扫描。

## 按需参考

- 设计对象、强制与建议能力：读取 [standard-v0.1.md](standard-v0.1.md)。
- 渐进接入和 CI 递归注意事项：读取 [adoption.md](adoption.md)。
- 生产仓库端到端执行步骤：读取并逐项执行 [production-adoption-checklist.md](production-adoption-checklist.md)。
- `assets/repo-template/` 只是候选资产，不是目标仓库事实。

## 证据与门禁补充契约

- 使用 --input 纳入额外测试、契约和配置；使用 --acceptance 明确实际覆盖范围。
- 执行前绑定版本，执行后检测输入变化。变化时记录失败，不得重写旧 Evidence 版本。
- subject_revision 失效原因会点名变化、新加入或移出的引用文件（依据 input_revisions）；没有
  input_revisions 的旧 Evidence 只给通用原因。`limitations` 不在不可变字段内，可补充说明。
- 同版本同方法同环境重跑按 supersedes 替代重叠验收条件；未解决失败不能被旧通过覆盖。
- 当前 Delivery failed/stale/unknown/not_run 阻止 verify ready；历史记录保留。
- deep fix 最终验证执行一次；静态重算、预览不运行命令，init 复用结果。
- 等级与 verification_execution 分开汇报；静态 L1 不代表执行成功。
- 检查豁免引用正式 Waiver，要求 Manifest waiver_approvers 授权、checks、scope 与有效期；
  不能用只有 reason 的 disabled_checks 获取等级。
- TODO 锚点外完整保留；Manifest navigation.overview 可映射已有导航，快照是辅助信息。
- 已有不同对象模型时，标准 source 显式为空并以 Manifest `object_models.<类型>` 声明 provider 与自定义
  source 键；声明完整才抑制该类型的原生 samples。它只约束 fixer，不代替 L2 adapter 或对象校验。

## 关键变更记录

完成重要任务时，按目标 AGENTS.md 约定新增变更片段，或更新既有 changelog/Changesets/Towncrier。
写明内容与原因、影响、实际验证、限制和关联对象；同一变化完善一条记录，未完成任务进入台账。
fix 只配置协作约定并创建缺失的空骨架，不替人编造历史或发布事实。检查通过仅证明约定已配置。
fragments 模式下功能分支不改根 CHANGELOG；片段合并到主分支后，由定时任务刷新根文件并按月归档。
优先用 new-change 生成片段；手写片段须通过 verify 的 change-fragment-invalid 检查。归档报告中的
late（晚到补录）、deferred（延后到下期）与 resumed（续跑）都不是错误，不要手工改写已有月度归档。

## 已有 AGENTS 内容优化

已有文件也必须执行 scan。命令逐项对照 Manifest 与检测来源；查看 content_items 的缺项和命中行，
以及 findings 的行号、依据和修正建议。标准命令使用代码块或行内代码表达。
fix 复用已有明确措辞，只补缺失项，刷新工具锚点；不得把人工原文重写成统一模板。
人工段落中的失效链接和旧命令需根据事实修正，不得用新段落掩盖旧问题。
报告 unchecked 与 limitations：复杂 shell、动态规则、自然语言矛盾和子目录继承仍需评审。
