# API 设计与契约验证

本指南适用于新 API 和兼容性变更。先复用目标仓库的需求、网关规范、契约和测试工具；项目可以采用
REST、POST + Action、RPC 或事件协议。Kit 不替项目选择风格，也不内置业务 API 的实现或通用 OpenAPI 校验器。

## 从场景到设计

1. 从调用方的一次完整任务开始：身份、前置条件、成功结果、失败恢复与非目标。将可观察行为写进已有
   Requirement 的 Acceptance；重要边界变化由 Owner 决策，Agent 草稿不自动批准。
2. 列出资源关系、ID 和租户作用域、状态迁移及跨操作不变量，再决定操作列表。必要时使用状态表或
   时序图；每个迁移说明触发者、前置状态、结果状态和失败行为。
3. 逐操作引用或定义协议路由、请求、响应和错误；引用项目的公共参数、签名、响应封装及其版本。
   采用 Action 网关时，应明确实际 URL、Action/Version 和逻辑操作名之间的关系。
4. 根据场景选择主题。`api` 覆盖基础 API 设计；异步、凭证和流式能力按需增加。检查项的事实源是
   `checklist/agent-ready-v0.1.yaml` 中的 document_conditions；不要另外维护一套复制的规则清单。
5. 复用已有契约定义字段，将行为与取舍写入 Design；重大备选方案比较写 ADR。补齐正反例，再按
   文档检查、语义评审、契约验证、实现测试的顺序核对。可以迭代，不要求先创建全部文档类型。

## 创建、导入与补充

以下命令在已接入 Manifest 的目标仓库执行；使用源码时以 `bin/agent-friendly-repo` 替代命令名。

```bash
agent-friendly-repo plan-docs --repo . --task "设计异步任务 API 与凭证轮换"
agent-friendly-repo new-doc design --repo . --title "任务 API" --slug task-api --topic api --topic async --topic credentials --interactive
agent-friendly-repo check-docs --repo . --path docs/workitems/active/task-api.md --strict --packet
```

目录按 Manifest 的 documents.directories.design 映射。`--topic` 可重复，自动去重。API 相关主题仅用于
Design；Requirement 仍聚焦行为和验收。未选主题不会强制增加问题。不涉及分页、更新或租约时，写明
不适用的具体依据；不能用空章节代替判断。

`plan-docs` 只给关键词候选；查看返回的 topics 和 questions，结合业务确认。`new-doc` 不会根据
正文关键词偷偷启用主题。`--from-file` 或 `--from-lark` 可以和 `--topic`、`--answers` 一起使用，
按标题别名搬运，包括 API 主题章节；尚未映射的原文保留为资料，需 Agent 整理。

批量回答示例位于 Skill 的 `assets/api-design/task-api-answers.yaml`，展示“创建任务并查询终态”的
起草示例及已知缺口。回答 key 与检查目录的 sections.key 一致；它是虚构教学场景，不是任何线上服务的契约。
使用前替换示例契约引用和项目约定。可先用 `--preview` 检查草稿，不写入目标仓库。

```bash
agent-friendly-repo new-doc design --repo . --title "任务 API" --slug task-api --topic api --topic async --answers /path/to/task-api-answers.yaml --preview
agent-friendly-repo amend-doc docs/workitems/active/task-api.md --repo . --type design --answers /path/to/revision-answers.yaml
```

amend-doc 只生成差异与 base_revision，不改写文件；回答仅可补充已启用主题。给旧 Design 启用 API
主题时，先按授权范围编辑 frontmatter 的 `topics: [api]`，再预览补齐差异并检查。原审批状态保持不变。
原有 migration/permissions 单章节补充方式仍可使用；启用后应在普通文档 topics 中声明以持续检查。

## 语义评审

`check-docs --packet` 将所选主题的评审要点加入 criteria，并绑定文档、显式引用契约、Manifest 和
规则摘要。Agent 必须阅读正本，对每项提供原文、行号、理由和结论，再用 `--review` 导入结果。
漏评为 unknown，输入变化为 stale，不能通过填齐章节就声称设计正确。详见[文档工作流](document-workflow.md)。

典型问题包括：多次注册额度与“一次性激活码”表述冲突；合并更新没有定义空数组清空行为；旧 Session
固定版本却受到即时凭证吊销影响；结果去重被误当作外部副作用只执行一次。用这些问题检查真实设计，
不把示例结论直接套到业务上。网关公共约定可以通过版本化引用复用，未读取时标注未知。

## 契约正本与验证接入

字段、类型和枚举优先维护在项目既有 OpenAPI、Protobuf、JSON Schema 或其他 IDL；Design 引用文件，
不再人工复制一套字段正本。兼容性基线必须使用可解析的已交付版本或明确的基线文件，并记录调用方范围。
公开文档中的“隐藏字段”与响应中真正不返回字段是不同约束，需分别验证。

| 检查层 | 项目提供的执行入口 | 能证明什么 | 不能证明什么 |
|---|---|---|---|
| 文档结构 | Kit check-docs | 元数据、章节、占位和引用 | 业务语义正确 |
| 设计评审 | review_packet 与逐项评审产物 | 本次阅读范围的语义结论 | 实现已交付或 Owner 已批准 |
| 契约校验 | 已锁定版本的 OpenAPI/Proto/Schema lint 或编译器 | 契约语法、引用和工具覆盖的规则 | 服务实际遵守契约 |
| 兼容性比较 | 项目选择的契约差异检查工具 | 对指定基线和策略的差异 | 自然语言行为及所有调用方都兼容 |
| 实现与契约测试 | 项目真实测试入口 | 正反例和测试覆盖内的实际行为 | 未测生产环境、并发规模与外部副作用 |

先在目标仓库建立能直接运行、失败返回非零的聚合入口，例如 `make verify-api`（此名称仅为接入示例，
Kit 不自动创建）。入口依次执行项目的契约校验、基线比较、请求响应样例校验和实现测试；不能只打印
“通过”。在 Manifest commands.verify 中指向包含它的总验证入口；已有 verify 应保留原检查并扩展。
`change_scopes` 中的 checks 使用项目约定的检查名；不要假设只配置一个名字就安装或运行了工具。

设计的 references 和 Delivery implementation.references 引用实际文件。即时模式通过 `verify --run-commands` 执行已配置的检查，报告实际覆盖范围。

以下示例仅适用于记录模式，可通过 `record-evidence --input` 绑定额外基线、工具配置或测试数据。

```bash
agent-friendly-repo record-evidence --repo . --delivery DLV-TASK-001 --acceptance REQ-TASK-001#AC-01 --input contracts/task.openapi.yaml --input contracts/baseline/task.openapi.yaml --limitation "仅测试环境；未验证生产负载" -- make verify-api
agent-friendly-repo trace --repo . --requirement REQ-TASK-001
```

这些 ID、文件和命令均为示例，须先用目标仓库真实对象替换。`record-evidence` 必须真实执行验证；覆盖
哪些 AC 就填写哪些，不能把 Schema 样例校验当成租约、鉴权或业务实现的验证证据。需要重新验证时生成
新 Evidence，绝不事后改旧摘要。发布状态由实际发布记录决定。

## 可运行的最小契约示例

Skill 的 `assets/api-design/` 包含 create-job 请求的 JSON Schema 和离线检查脚本。可以直接运行：

```bash
python3 /path/to/agent-friendly-repo/assets/api-design/check_contract.py
```

它验证合法请求、缺失字段、空幂等键、类型错误和未知字段的正反例，需要 Kit 已有依赖 jsonschema。
只证明请求结构；没有服务端、兼容性比较、幂等存储或权限测试。真实项目应替换成上表中的真实入口。
