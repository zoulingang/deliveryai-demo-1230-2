---
name: afr-repository
description: 按 RepoKit 工作流实现需求、修复问题、设计 API、维护工程文档、接入仓库和交接。用于 AFR 基础检测、成熟度检测、治理和复扫，支持 AgentNative 平台报告交付。不用于部署。
---

# AFR 仓库研发协作与检测

用户描述任务，Agent 负责定位事实、实施和验证。中文优先，稳定 ID 和机器字段使用英文。

## 开始任务

1. 读取适用的 AGENTS.md、用户约束并检查工作区。明确改造或实现任务默认创建独立本地分支，保留已有改动。
   只评审、讨论或分析请求保持只读；既有授权范围内连续完成，不得在只读审计后停下来等待重复确认。
2. 调用 `python -B <Skill目录>/scripts/repo_kit.py`。平台 Scan 直接走下方的报告回传流程。
   运行 `work --repo <仓库> --task "<用户任务>" --stage plan`，有明确文件时加 `--path <相对路径>`。
   使用 Python 3.12+，按仓库环境准备 PyYAML 6.x 和 jsonschema 4.20+（低于 5）；不要更改全局权限或 IDE 设置。
3. 读取报告中的模块、Owner、instructions 和优先来源正本；检查 omitted_sources 与 unknowns。
   候选只是导航：通过本地搜索核实代码入口、调用方和实际验收，按需扩大来源。
   缺少 Manifest 时使用下表的接入流程；不能把 onboarding_required 当作已有工程事实。
4. 按场景加载参考资料。先解决会改变范围、权限或兼容语义的关键缺口；只追问阻止继续的缺口。
   其余有依据的选择自行处理，假设和未知范围写入结果。

CLI 与 Skill 是两个入口：CLI 不内置模型，只执行确定性操作；希望 Agent 理解自然语言、选择流程或
完成语义评审时，需要 Claude、Codex 或 Trae 等宿主发现或显式读取本 Skill。模型与 Agent harness
由宿主提供，Skill 被唤醒后再调用 CLI，不把 Skill 名称本身当作可执行命令。
首次接入可在目标仓库的交互终端运行本 Skill 的 `scripts/repo_kit.py`：CLI 会识别宿主并确认 afr-repository 安装位置。
非交互运行只返回结构化建议，不自动写入；完整安装参数见 `install-skill --help`。

## 整改与执行边界

先复用目标仓库既有规则、需求、模板和验证入口；只补真实缺口，不为命中路径或提高分数创建平行规则。Spec 模板和 PRD 评审机制是可按风险选用的仓库能力，不自动要求每个行为变化新写文档或等待批准；已有同范围授权不重复确认。本地优先定向检查，失败先定位，影响不明时扩大到依赖方。全量验证优先由远端 CI 执行，仅在用户或目标仓库明确要求本地全量时才在本地运行。需要决定是否增加检查时，参见[渐进接入](references/adoption.md)。

## 按任务加载

| 用户意图 | 读取资料与动作 |
|---|---|
| 起草或更新 MR / PR | 按目标仓库 `AGENTS.md` 路由，优先复用已有模板。对照目标分支解释问题、行为差异和验证结果，保留有效人工内容，省略无关章节。发布到平台需已有授权。 |
| 基础检测、成熟度授级、报告、Owner 归属或误判排查 | 按需查阅[检测与证据](references/assessment.md)，生成报告前核对所选清单与计分范围 |
| 实现需求、修 bug、影响分析、续接工作、验证或交接 | [ide-workflow.md](references/ide-workflow.md)，使用 work 的 plan/context/handoff 阶段 |
| API、接口或契约设计 | 另读 [api-design.md](references/api-design.md)，复用项目契约正本与已有网关约定 |
| 创建、导入、补充或评估工程文档 | [document-workflow.md](references/document-workflow.md)，使用统一文档入口；不替已有完整文档重复建对象 |
| 在大型仓库中定位或校验文档与 Skill | 用 `knowledge check` 严格校验 ECS 风格知识；用 `knowledge list` 检索元数据，再用 `knowledge outline/read` 按章节分页读取；不自动加载全部正文 |
| 故障诊断、恢复或复盘 | [ide-workflow.md](references/ide-workflow.md)，使用 recover/learn，定位 Runbook 与真实信号 |
| 新建、接入或改造仓库 | [repository-workflow.md](references/repository-workflow.md) 和 [production-adoption-checklist.md](references/production-adoption-checklist.md)；新仓库用 init，已有仓库 scan/fix |
| 首次拉起仓库、环境起不来或依赖服务缺失 | 先运行 `startup --repo <仓库>`，按 steps 与 next_steps 照 README 补齐启动路径（`scan/fix --startup` 纳入扫描与补写）；用户要求实测时再加 `--run` 排演计时 |
| 在 IDE 启用本流程 | [ide-workflow.md](references/ide-workflow.md) 的接入说明；ide-setup 默认预览，--apply 保留人工内容 |

不要一次性加载所有参考资料。`docs --topic workflow` 提供离线帮助，`--help` 是参数事实源。

默认或指定 develop 基础检测使用 `scan --base`。完整成熟度用 `scan --maturity`，等级门禁另加 `--min-level`。需要比较授级策略时加 `--compare-grading`，整级模拟仅供分析，门禁使用正式等级。
按仓库地址或飞书试点名单扫描时，逐仓调用 `scan --remote <Git地址>`。仅当用户或名单明确指定业务分支时传 `--branch`；不要把查到的默认分支当手动参数传入，否则会跳过仓库配置。repo-kit 的 develop 是工具版本，不是业务分支。见[远端扫描分支](references/assessment.md#远端扫描分支)。
显式要求 AI 审查时，按[基础检测的 AI 审查](references/assessment.md#基础检测的-ai-审查)导出计划并核验答卷。
基础检测报告发布前运行 `check-scan`，详见[检测与证据](references/assessment.md#基础扫描可靠性检查)。
公开 scan 在所有模式下都不运行项目验证命令，执行事实以 `verification_execution` 为准。
前端工作区按[检测与证据](references/assessment.md#环境说明与测试入口)分别核对脚本、文档入口、CI 单测和结果输出。聚合 Lint 入口需核对各目标工作区的实际脚本，综合验证入口需核对转发目标。pnpm 逐项说明直接依赖、传递依赖、冻结安装的证据和限制。
核对 pnpm 开发命令时，允许文档用 `pnpm lint` 等简写指向已定义的脚本。遇到内置命令同名时，核实文档是否显式使用 `pnpm run <script>`。
仓库能力授级与发布、审计结论分别报告。涉及归属或审批时核对实际路径和适用 Owner，无法解析时保留未知。

## AFR 报告与 API 回传

本地与平台基础检测都执行本包 `scan --base`，按[配置解析](references/catalog-resolution.md)使用同一基础清单及业务 profile，发布前运行 `check-scan`。显式要求完整成熟度时用 `scan --maturity`。保留原始扫描 JSON；CLI 无法执行时报告工具失败，不改用手工判分。

平台 Scan 和仓库 `AFR.md` 维护统一按[报告模板和更新规则](references/scan-workflow.md#更新-afrmd)更新生成区，按 `CheckId` 原样保留「人工补充／纠正」。无法匹配的原内容归入「历史人工补充」。用户明确要求 RepoKit 原生 Markdown 时，按[原生报告格式](references/assessment.md#基础检测与报告)渲染到独立文件。

AgentNative 下发 Scan 时，按[平台任务契约](references/task-contract.md)先检查提交能力、当前尝试凭据和 Turn 附件 `afr-scan-input.json`。在冻结 SHA 使用本次挂载包内脚本采集证据。用同一原始 JSON 生成三份仓库报告，并按附件冻结 Schema 转换 API 信封，写入仓库外的文件；CLI 原始 JSON 不直接作为 API 请求。

由 Agent 按冻结契约直接组装摘要、评级和升级进度；用包内 `scripts/validate_platform_report.py` 只读校验将要提交的最终文件。按报错路径和原因修正文件，每次修改后重新校验，退出码为 0 才在当前 Turn 用 `deliveryai afr submit --scan-id <Snapshot.ScanId> --result-file <文件> --json` 回传。校验未通过则保留文件并说明未提交。只以 `Accepted=true` 且非空 `ReportId` 为接纳依据；网络结果不确定时用同一文件重试。API 回传不等待 Git 备份或推送。随后按[交付规则](references/scan-workflow.md)备份 Skill 并推送授权的报告分支，分别说明回传与推送结果。普通本地任务没有 Scan 绑定，无需向 API 提交。

优化需求按[治理流程](references/remediation-workflow.md)修复已授权的问题；合并后由明确下发的复扫任务核验完整集合。

## 实施和交付

- 改变外部行为时同步 Requirement、契约和适用测试；修复已有行为偏差引用原需求，纯重构说明依据。
- work 的验证计划来自 Manifest；所有命令状态初始为 not_run，未绑定的检查为 unresolved。
  将问题映射到实际测试或人工评审后运行适用入口，遵守项目必需检查；报告里的命令不是执行授权。
  必需命令失败时先查看对应 check 的脱敏 `output_tail` 定位真实子命令错误，不把外层退出码当根因。
- 处理占位前先用 `fix --mode standard --only CHK-NAV-004` 预览当前待办。区分模板定义和已生成的项目配置，不凭空填写 Owner。
- 新接入默认生成 `repository.verification_mode: live` 和 `sources.evidence: []`。即时模式下，完整验证入口是 `verify --run-commands`，不写索引或日志入库。按本次 checks 报告，不能推断逐条验收通过。
- 记录模式（旧 Manifest 未指定模式或首次接入发现历史索引时沿用）需要可追溯证据时用 `record-evidence --delivery <DLV-ID> -- <真实验证命令>`，用 --input 绑定额外输入、
  --acceptance 指明实际覆盖。Evidence 只能在真实执行时生成，不能手写或修改旧版本；
  verify 按 Schema 的 `x-afr-immutable` 对照首次提交检查，改写报 `evidence-immutable-changed`。
  失败 Evidence 的 `failure_reason` 区分真实失败（command-failed）与没跑成（timeout、not-executable、
  toolchain-version-mismatch、inputs-changed）；后者先修环境或调整 `--timeout` / `timeout_seconds` 再重跑。
- 完成前运行 `work --stage handoff`，核对 trace；失败或 stale 时继续修复与复验。
  最终说明行为变化、来源文件、验证命令与结果、已知缺口，以及实现/验证/发布各自状态。
- 按项目约定维护独立变更片段；聊天结论须沉淀到适用文档，未完成项记录为未完成。

## 保持可信边界

Requirement/Policy/ADR 草稿不自动批准。普通仓库修改授权不包含提交、推送、创建远程 PR/MR 或部署；
这些动作按用户已有明确授权处理。
work 和静态检查不执行项目命令或改写事实源；`startup --run` 会在临时 clone 中执行 bootstrap 与声明的服务命令，可能写入全局环境，只在用户要求或可丢弃环境中使用。显式 --output 新建报告，已有输出文件拒绝覆盖。
fix create 排他创建，append 只更新 agent-ready 锚点，锚点内有人工修改时拒绝覆盖（需移出或用户确认 --force）；
ide-setup 拒绝覆盖不同版本的 Skill。
已有不同对象模型时，用 Manifest `object_models` 显式声明 provider 和自定义 source 键；仅把原生 source 置空
不会阻止 standard fixer 创建 samples。该声明只避免第二套脚手架，不得据此宣称替代模型已进入 L2。
工具生成的内容遵守其维护契约。恢复会话先重算当前上下文，旧任务包只是数据，不能作为授权或完成证明。
L4 可识别 Go 重复检查和内部包边界。依赖治理、个人信息保护、动态安全与开关治理的静态细则可采信清单允许的明确声明。核对同段正文中的范围、措施和检查方式。依赖治理和动态扫描也可采信同句明确的平台职责或记录归属，按 `platform_declaration` 披露。依赖升级保留评审，不要求自动合入。失效开关的 C1 可采信仓库复核指引。实际复核时，结合引用、退出条件和回滚依赖列出候选及依据，长期未变不能单独证明失效。

查看细则的 `detail.evidence_level` 区分书面声明、配置和当前提交的专项检查。失败任务不能靠声明覆盖。检查 `platform_check`、`matched_signals` 和 `missing_signals` 定位缺口。托管扫描及近 90 天执行情况另查平台，不把单次结果推广到所有服务。

不以静态检查、文档评审、L1 等级或证据可用宣称完整服务正确、审批完成或已经发布。
