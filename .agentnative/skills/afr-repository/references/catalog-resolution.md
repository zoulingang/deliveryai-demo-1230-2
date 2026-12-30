# RepoKit 检测清单与业务配置

基础检测统一使用 [checklist/agent-base-v0.1.yaml](../checklist/agent-base-v0.1.yaml) 和 `scan --base`；完整成熟度使用 [checklist/agent-ready-v0.1.yaml](../checklist/agent-ready-v0.1.yaml) 和 `scan --maturity`。两种模式各自加载完整清单。平台扫描核验 [source-baseline.json](source-baseline.json) 中的基础清单路径及 SHA-256；不下载新版或回退到另一清单。

基础检测只读取绑定提交中的可选 `.agentnative/config/repository-base.yaml`；`repository-maturity.yaml` 只用于完整成熟度检测。如果历史平台基础检测的覆盖配置仍有需要，按 [上游 profile Schema](../schemas/repository-maturity-profile.schema.json) 和基础检查 ID 迁移，作为独立的业务配置变更。扫描不自动复制、转换或回退到旧配置。

确需定制时可参考[基础检测配置样例](../assets/repository-base.example.yaml)。

选集、项和细则覆盖、skip 和暂缓细则均由 RepoKit 按[上游流程](assessment.md#基础检测与报告)解析。以扫描 JSON 中的 `checklist.resolution`、实际检查状态和证据为准。记录业务配置的路径及字节摘要，不能用只有 ID 的摘要替代实际配置。无 profile 时继承完整清单；格式或 ID 非法时报告工具错误，不静默跳过。
