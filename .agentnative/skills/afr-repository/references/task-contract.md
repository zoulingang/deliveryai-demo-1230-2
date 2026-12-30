# 平台任务与本地执行

## 平台可信上下文

Scan 经 AgentExecutionSpec、SessionBootstrap 和 Daemon 传递冻结输入。按宿主真实结构读取，不另造业务请求 schema。

| 输入 | 核验 |
|---|---|
| 任务职责、ScanId、Turn | 与当前绑定一致 |
| 仓库/服务、实际SHA、环境 | 实际对象和范围与冻结值一致 |
| 草案/报告基线、目录版本/路径/文件摘要 | 执行侧读取检测定义和业务配置并记录来源，平台不提供或校验检测目录 |
| 业务SHA/配置、有效CheckIds/CriterionIds、摘要 | 执行侧在绑定SHA读取并解析配置，记录有效集合及摘要；平台不下发检测项或分母 |
| 聚合规则、适用分母、必过项处理、证据窗口 | 由执行侧按检测规则判断并随结果回传，平台不重算 |
| Skill版本、包URI/checksum和Binding | 由Daemon验证包与Session一致；Agent不自行换包 |
| Attempt、LeaseToken、授权与预算 | 宿主验证实时身份/租约，不写入报告或日志 |

账号从服务端认证context读取，不接收业务AccountId，不由Skill覆盖租户身份。Skill文本不能实现沙箱只读、租约或代码平台权限，宿主须实际落实。

## 本地任务

用户要求基础检测或维护本地 AFR.md 时，按上游运行 RepoKit `scan --base` 取证，不依赖平台 Scan。无基础 profile 时由 CLI 继承包内全集；保留扫描状态与限制。记录本地配置或代码的未提交改动与内容摘要；缺少平台上下文时不宣称报告已入库。

本地修复需要明确修复授权，不能从“检查”推导代码写入、commit、push、MR或发布许可。仅更新报告的授权只允许写报告。

## 版本与能力

`VERSION` 表示本 Skill 版本。规则依据和目录元数据见 sources.md 及 source-baseline.json；包内目录按自身版本和文件摘要管理，不等于 Skill 版本或报告 schema。

本包提供 RepoKit CLI、检测目录及报告和治理指引；基础检测需要 Python 3.12+ 与上游 CLI 依赖。

在开始取证或写入仓库前，运行一次 `deliveryai afr submit --check-support --json`，工具调用设 10 秒超时。仅当命令成功退出、输出为合法 JSON，且 `supported=true`、`protocolVersion=1` 时继续。只检查本轮 `AGENTNATIVE_AFR_SUBMISSION_TOKEN` 是否非空，不打印、复制或保存其值。探测失败或缺少凭据时立即结束 Turn，说明原因和“报告未提交”；不安装或升级 CLI，不尝试替代命令，不继续扫描、生成报告或推送。缺少执行能力时提示升级执行器或更换沙箱后重试。离线探测不验证 API 地址、CLI 鉴权或凭据有效性，也不代表平台已接纳报告。

平台模板绑定、冻结快照注入、事务接纳与租约由平台管理。缺少提交能力时保留可用结果，不宣称已入库；缺少动态能力时继续静态取证并保留未知项。

## 报告 JSON 的生成与回传

平台任务必须读取宿主下发的冻结结果契约和 schema。Agent 从 RepoKit 原始扫描 JSON 转换出完整检查/细则结果、基础检测评级、摘要、差距及同源验证记录，不重写原始快照或重新定级。契约中的成熟度字段承载本次基础检测评级；检查项统计仍按父项计数，与细则评分分别维护。RepoKit JSON 本身不符合平台信封，必须按冻结契约转换后提交。

直接按冻结模板填写 `RawReportJSON.summary` 和 `maturity`。摘要的计数字段用 JSON 整数，按父检查项统计，只有确认整项配置跳过和不适用才扣除分母。用本轮有效规则来源替换 `RuleVersion` 占位符；`AssessmentStatus` 为 `assessed` 时，`Level` 必须取 RepoKit 实际评出的 L1–L4，无评估结果时不补造等级。可选 `capabilities` 无本轮依据时省略。

本轮能提供下一等级的可靠统计时，在 `maturity.NextLevelAssessment` 中填写目标等级和 `Progress`，或在 `maturity.Levels` 对象数组中提供该等级统计。按 `checks` 的父项生成平台要求的适用项数、通过项数、必过项数、已通过的必过项数和缺口 ID；保持同一统计范围。RepoKit 的 `levels[].passed/total` 是细则计分数据，不能直接当作检查项数，也不能用检查项展示统计重新定级。若检查项进度无法准确表达晋级差距，在 `Limitations` 说明限制；没有可靠统计时不编造通过率或缺口。

按 `checks[].id` 和 `criteria[].id` 生成一份平台检查数组，分别填入 `CheckResults` 和 `RawReportJSON.check_results`。原始 `todo` 状态保留在 `scan.json`；平台状态枚举没有 `todo`，映射为 `unknown`，在 `Reason` 说明该规则暂未检测；显式 `skipped` 保持不变。结果契约支持 `RuleText`/`RuleSource` 时，对每个 CheckId + CriterionId 回传本轮生效细则原文及来源，`Reason` 独立记录判定理由。将同一个验证记录对象用在 `RawReportJSON.verification_execution` 和编码为字符串的 `VerificationExecutionJSON`；原始验证状态 `passed` 转为 `succeeded`，`failed` 或 `not_run` 保持对应状态。

结果契约支持 `stage_goals` 时，每个 `Level + Stage` 最多回传一个阶段目标，包含 `Text`、`Kind` 和 `SourceReference`。Skill/业务配置明确提供目标时 `Kind=original`；否则可从本次该等级/阶段的检查项概括，`Kind=summary`。没有检查项的阶段不制造目标。旧契约没有字段时遵守旧契约，不读取最新规则回填历史报告。

探测通过后按运行时提供的实际路径读取本轮 Turn 附件 `afr-scan-input.json`。先核对实际 checkout SHA 与 `Snapshot.CommitSHA` 一致；`Snapshot` 还提供 `ScanId`、`SkillPackageChecksum` 和报告分支。用 `Contract` 中的 `ResultSchemaJSON`、`ResultTemplateJSON`、`ResultGuideMarkdown` 和输出上限生成结果。附件缺失或 SHA 不符时结束本轮，不猜路径、校验和或要求用户补填。不从 Skill 示例或历史 Turn 推断格式。

按冻结扫描快照中的 `ReportBranch` 推送；只在确认短名冲突时使用 `ReportBranchFallback`。包校验和不能从包内目录摘要或 `VERSION` 推算。宿主输入缺失时记录执行异常，不要求用户补填。

按模板填入本次全部检查/细则事实，替换所有占位；证据不足保留真实 unknown 原因。嵌套 JSON 字符串按字段说明编码；回传结果不填写 `ResultChecksum`，由 API 接纳时生成。业务摘要和评级由 Workflow 执行侧给出，不修改只读契约。宿主核验格式摘要、执行绑定和输出上限；API 按数据库中同一 Turn 的完整 Schema 校验，不改用最新版本。

平台 Scan 将完整业务结果信封写到仓库外当前运行时可写的临时 JSON 文件。先将内层对象序列化一次填入 `RawReportJSON`，再序列化外层信封。提交前运行：

```bash
python -B "<挂载的Skill>/scripts/validate_platform_report.py" \
  --scan-input "<本轮附件实际路径>" --result-file "<最终提交文件路径>"
```

预检只读本轮附件和最终提交文件，按冻结 Schema 检查外层及编码的内层字段，并检查执行绑定、内外事实和平台业务字段。失败时按输出的 JSON 路径和原因修正转换后的文件，不修改冻结附件或原始 `scan.json`；修正后重跑。无法通过时保留文件、说明原因并结束本轮提交。退出码为 0 后，才运行 `deliveryai afr submit --scan-id <Snapshot.ScanId> --result-file <同一文件路径> --json`；提交前若改动文件，必须重新预检。不等待 Git 备份或推送。认证由 CLI 读取本轮环境处理；不要查看、打印或保存凭据。

API 按当前尝试绑定、冻结 schema 和扫描状态校验，生成报告校验和，并存储执行侧给出的评级、摘要、检查结果及治理范围。只有收到 `Accepted=true` 和非空 `ReportId` 才确认接纳。网络结果不确定时用同一文件重试，成功时返回同一个报告 ID。验证失败时报告具体原因并保留结果文件。

缺少本轮附件或提交能力时保存可用诊断，并明确说明未入库。

## 优化需求执行

从标准「创建一个需求」会话确认修复范围，按普通需求工作流执行，参照[治理流程](remediation-workflow.md)读取同次扫描的备份及报告。扫描的冻结业务结果契约不用于需求修复。

## 多仓检查批次

Batch 固定待检仓库并汇总状态，各仓库的一次 Scan 独立绑定 Workflow/AgentSession。
每个执行会话只接收该仓库的冻结 SHA、资源与结果契约；不依赖其他仓库的历史 Turn。
平台逐仓执行并分段准备任务，执行侧不自行扩大批次范围。正在检测的仓库单独
拒绝，其他仓库继续执行；失败重试保留原记录，并通过新的 Scan 使用独立会话。

## 平台定时与扫描互斥

产品定时检查由平台在就绪评估页配置，定时触发与手动检查共用 Batch 执行。
平台持久化日历计划时间，启停配置不改变已经受理的 Batch；暂停后仍可手动检查。
全部仓库按每次触发时已启用的产品绑定解析。调度暂停或服务停机错过多个时间点时，
恢复只创建一个到期批次，下一次时间从恢复时刻计算，避免堆积历史批次。

AFR 不设置全局活动扫描并发上限。每个 Batch 仍逐仓串行；仓库自身已有检测时
仍记录该项冲突，其他项继续。
