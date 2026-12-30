# Pilot v0.1 摘要

权威完整版本位于 Kit 仓库 `docs/rules/git-native-engineering-pilot-v0.1.md`。

## 必须能力

- Manifest 映射对象入口、模块、Owner 和可执行命令。
- Requirement 保存行为、Acceptance、非目标与定义审批状态。
- Delivery 分开保存实现声明和按环境发布声明。
- Evidence 绑定 Requirement 内容摘要、实现版本、方法、范围、结果、产物和限制。
- Policy 支持自动执行或带 Reviewer/criteria 的人工评审。
- Waiver 具有批准人、补偿措施、期限和后续修复，且不能由 Agent 批准。
- ADR 在发生重要决策时使用，不要求凭空创建历史 ADR。
- CI 与本地复用检查入口。

## 建议能力

- Repo Profile、R1/R2/R3 风险建议、路径级检查映射。
- PR Contract 自动检查、Markdown 追溯视图、Evidence 自动采集。
- 跨仓引用字段预留；v0.1 不承诺跨仓事务一致性。

## 状态语义

- Definition：`draft | accepted | deprecated`。
- Implementation：`not_started | in_progress | implemented | blocked | unknown`。
- Verification：由 Evidence 派生为 `not_run | passed | failed | stale | unknown | not_applicable`。
- Release：`not_released | partial | released | failed | rolled_back | unknown | not_applicable`。

禁止使用一个人工 `done` 或百分比替代这些维度。
