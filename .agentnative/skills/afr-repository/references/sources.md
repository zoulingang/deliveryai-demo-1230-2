# 规则依据

本 Skill 从 RepoKit 1.4.0（提交 `c80370330af71ec5224e03aae7dabd7129b5488f`）移植，统一入口为 [SKILL.md](../SKILL.md)。本地和 AgentNative 平台基础检测共用包内 [checklist/agent-base-v0.1.yaml](../checklist/agent-base-v0.1.yaml)，共 64 项、128 条细则。包内版本、清单字节摘要和上游提交见 [source-baseline.json](source-baseline.json)。

完整成熟度清单在 [checklist/agent-ready-v0.1.yaml](../checklist/agent-ready-v0.1.yaml)，和基础清单有独立的 profile 与评分口径。旧报告和已冻结任务沿用原包和原口径，不用新包回填历史结果。

移植时移除了两份文件中的内网文档出处 URL，保留工具识别平台所需的主机名。IDE 安装和平台使用同一份入口、[Agent 配置](../agents/openai.yaml)及报告回传契约。Skill 版本见 `VERSION`，上游 CLI 版本见 `REPOKIT_VERSION`。

AgentNative 平台额外要求冻结输入、报告格式和提交回执，流程见[平台检测与报告](scan-workflow.md)。这些要求不改变原始扫描 JSON 的判据或评分。
