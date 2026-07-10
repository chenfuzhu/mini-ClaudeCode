# NAS Document Governance Agent

面向 Linux NAS 的企业文档治理 Agent。

本项目的长期目标是为公司内部文档提供一个可审计、可协作的人机交互入口：员工可以通过 Agent 查找 NAS 中的资料，也可以把文档交给 Agent 进行命名、归档和入库。

但当前阶段的重点不是直接替代人工整理文件，而是先帮助公司完成存量资料治理规划。

## 项目背景

公司现有大量资料分散在员工电脑、本地目录、共享盘和历史归档中。这些资料通常存在以下问题：

- 文件来源割裂，目录结构不统一。
- 同一资料存在多个副本或多个历史版本。
- 文件命名缺少规范，难以判断内容、归属和版本。
- 项目、客户、部门、业务流程之间的边界不清晰。
- 人工迁移到 NAS 后，仍然需要系统化盘点、去重、分类和治理。

本项目希望在资料正式治理前，先通过 Agent 对 NAS 新空间中的原始导入资料进行盘点和分析，辅助团队制定目录结构、命名规范和迁移计划。

## 当前阶段

第一阶段：存量资料盘点与治理规划。

Agent 在这一阶段应主要负责：

- 扫描 NAS 原始导入区，生成文件清单。
- 提取文件路径、名称、扩展名、大小、修改时间等基础元数据。
- 识别完全重复文件和疑似重复文件。
- 基于路径、文件名和文档内容，辅助判断资料归属。
- 生成目录结构建议。
- 生成文件命名规范建议。
- 生成可审查的迁移和重命名计划。

重要原则：第一阶段默认只生成治理方案，不直接移动、删除或重命名原始文件。

## 长期目标

第二阶段：文档入库与交互式检索 Agent。

当目录规划和命名规范稳定后，Agent 将演进为公司内部文档管理入口：

- 员工上传文档后，Agent 自动识别内容并建议文件名。
- Agent 根据治理规则把文档归档到正确目录。
- 员工通过自然语言查询资料，不必了解 NAS 的底层目录结构。
- Agent 返回文档路径、摘要、版本信息和相关资料。
- 所有入库、重命名、移动和检索行为保留审计记录。

## 建议的 NAS 工作区结构

```text
/nas/company-docs/
  00_raw_import/          # 员工电脑资料原始导入区，只读保留
  01_inventory/           # 文件清单、hash、基础元数据
  02_analysis/            # 重复文件、相似文件、聚类结果
  03_proposals/           # Agent 生成的目录和命名治理方案
  04_reviewed_plan/       # 人工确认后的治理方案
  10_managed_library/     # 正式治理后的文档库
```

## 计划中的核心能力

```text
scan_files              # 扫描 NAS 原始资料
fingerprint_files       # 计算 hash、大小、mtime，用于识别完全重复
extract_metadata        # 提取扩展名、时间、路径等基础特征
extract_text            # 从 PDF、DOCX、TXT、MD 等文件提取文本
detect_duplicates       # 检测完全重复和疑似重复
cluster_documents       # 按内容、路径、文件名聚类
suggest_taxonomy        # 生成目录结构建议
suggest_naming_rules    # 生成命名规范建议
generate_migration_plan # 生成移动和重命名计划，默认 dry-run
search_documents        # 在治理后的文档库中检索资料
```

## 安全与治理原则

- 原始导入区默认只读保留。
- 所有批量移动、删除、重命名操作必须先 dry-run。
- Agent 只能生成建议，关键治理动作需要人工确认。
- 文件治理计划应可追溯、可回滚、可审计。
- 通用 shell 能力应被严格限制，避免 Agent 越权操作 NAS。
- 文档权限、敏感资料和审计日志应作为核心能力设计，而不是后期补丁。

## 当前代码状态

当前代码已经具备 Phase 1 的本地 CLI 原型：

- Typer CLI 入口。
- 工具注册表。
- Pydantic 参数 schema。
- 工具权限策略。
- 工具执行器。
- 基础文件读取、文件列表、写文件和 shell 工具。
- Fake model adapter，用于测试模型工具调用流程。
- `mcc nas` 命令组。
- NAS 工作区初始化。
- 原始导入区只读扫描。
- SQLite inventory。
- SHA-256 文件指纹。
- TXT、MD、CSV、PDF、DOCX、XLSX、PPTX 文本提取。
- 完全重复和疑似重复检测。
- dry-run 迁移和命名计划。
- Markdown、CSV、JSON 治理报告输出。
- 治理评估报告、质量信号统计和机器可读治理指标。
- 人工审核 CSV 导入。
- 默认 dry-run 的受控执行，显式 `--apply` 时复制到正式库。
- 执行 manifest 和回滚计划生成。
- 基于 SQLite 元数据和摘要的本地检索。
- OpenAI-compatible 模型适配器，同时支持 Chat Completions API 和 Responses API。

这些能力会逐步从通用 coding-agent 原型，收敛到 NAS 文档治理 Agent 的垂直工具链。

## 本地开发

安装依赖并运行测试：

```bash
uv run pytest -q
```

查看 CLI 帮助：

```bash
uv run mcc --help
```

查看已注册工具：

```bash
uv run mcc tools
```

以 JSON schema 形式查看模型可用工具：

```bash
uv run mcc tools --json
```

初始化 NAS 治理工作区：

```bash
uv run mcc nas init --workspace /nas/company-docs
```

运行 Phase 1 只读分析流水线：

```bash
uv run mcc nas analyze --workspace /nas/company-docs
```

流水线会读取 `/nas/company-docs/00_raw_import`，并把 inventory、分析结果和治理建议写入工作区内的 `01_inventory`、`02_analysis`、`03_proposals`。

常用报告输出在 `03_proposals`：

- `inventory_summary.md`: 文件数量、大小、扩展名、可解析状态和重复组摘要。
- `duplicates.csv`: 完全重复和疑似重复文件清单。
- `unsupported_files.csv`: 暂不支持解析或只能做元数据盘点的文件。
- `taxonomy_proposal.md`: 目录结构与归属、文档类型候选建议。
- `naming_rules_proposal.md`: 命名规范建议。
- `migration_plan.csv`: dry-run 迁移和重命名建议，供人工审核。
- `governance_evaluation.md`: 面向负责人审阅的治理质量评估。
- `quality_signals.csv`: 每个文件的低置信度、重复候选、仅元数据、通用文件名等质量信号。
- `governance_metrics.json`: 后续程序可读取的治理指标。

启用 Qwen 进行分类、命名和目录建议增强：

```bash
uv run mcc nas analyze --workspace /nas/company-docs --use-llm
```

小规模试跑时建议限制 LLM 文件数量：

```bash
uv run mcc nas analyze --workspace /nas/company-docs --use-llm --llm-max-files 50
```

LLM 分类结果会缓存在 `01_inventory/inventory.sqlite` 中。相同文件上下文、相同模型和相同 prompt 版本再次运行时会复用缓存。如需强制重新调用模型：

```bash
uv run mcc nas generate-plan --workspace /nas/company-docs --use-llm --no-llm-cache
```

默认每次模型请求最多带 8 个文件上下文，可按需要调整：

```bash
uv run mcc nas analyze --workspace /nas/company-docs --use-llm --llm-batch-size 12
```

导入人工审核后的迁移计划：

```bash
uv run mcc nas approve-plan --workspace /nas/company-docs --plan-csv 03_proposals/migration_plan.csv
```

模拟执行已批准的计划：

```bash
uv run mcc nas execute-plan --workspace /nas/company-docs
```

显式复制已批准文件到正式库：

```bash
uv run mcc nas execute-plan --workspace /nas/company-docs --apply
```

搜索 inventory 和文本摘要：

```bash
uv run mcc nas search "合同 客户" --workspace /nas/company-docs
```

## 模型接入

当前提供 `OpenAICompatibleAdapter`，用于接入 OpenAI 官方接口或兼容 OpenAI 协议的私有/第三方模型网关。

支持两种模式：

- `api_mode="chat"`：请求 `/v1/chat/completions`。
- `api_mode="responses"`：请求 `/v1/responses`。

环境变量：

```bash
export OPENAI_MODEL="your-model"
export OPENAI_BASE_URL="https://api.openai.com/v1"
export OPENAI_API_KEY="your-api-key"
export OPENAI_API_MODE="chat"  # chat 或 responses
```

示例：

```python
from mcc.models import ChatMessage, OpenAICompatibleAdapter

model = OpenAICompatibleAdapter.from_env()
response = model.generate(
    messages=[
        ChatMessage(role="user", content="请根据摘要判断文档类型")
    ],
    tools=[],
)
```

NAS 场景下，调用模型前应只传入文件名、相对路径、扩展名、摘要、关键词和统计特征，不直接传原始文档全文。

### Qwen 3.7 Plus

项目内置 `qwen3.7-plus` provider preset，默认使用 Responses API，并连接到阿里云兼容 OpenAI 协议 endpoint：

```bash
export QWEN_API_KEY="your-api-key"
```

```python
from mcc.models import ChatMessage, qwen37_plus_adapter

model = qwen37_plus_adapter()
response = model.generate(
    messages=[
        ChatMessage(role="user", content="请根据摘要判断文档类型")
    ],
    tools=[],
)
```

也可以复制 `.env.example` 到本地 `.env` 后自行填入密钥。项目根目录运行 CLI 时会自动读取 `.env`；如果要手动加载到 shell 子进程，请使用：

```bash
set -a
source .env
set +a
```

`.env` 已被 `.gitignore` 忽略。

本地 Mac 模拟 NAS 时，可以使用任意临时目录作为 workspace：

```bash
tmpdir=$(mktemp -d)
uv run mcc nas init --workspace "$tmpdir"
mkdir -p "$tmpdir/00_raw_import/员工电脑/项目A"
cp /path/to/sample-docs/* "$tmpdir/00_raw_import/员工电脑/项目A/"
uv run mcc nas analyze --workspace "$tmpdir" --use-llm --llm-max-files 20
open "$tmpdir/03_proposals"
```

## Roadmap

### Phase 1: 存量资料治理规划

- 扫描 NAS 原始导入区。
- 建立文件 inventory。
- 增加 hash 指纹和重复文件检测。
- 支持 PDF、DOCX、TXT、MD 等文档文本提取。
- 生成目录结构建议。
- 生成命名规范建议。
- 生成 dry-run 迁移计划。

### Phase 2: 受控治理执行

- 支持人工确认后的批量移动和重命名。
- 保存治理计划和执行结果。
- 支持回滚或人工修正。
- 建立 SQLite 或其他轻量索引库。

### Phase 3: 日常入库与检索

- 支持员工上传文档并自动建议命名和归档。
- 支持自然语言查询 NAS 文档。
- 支持文档摘要、版本关系和相关资料推荐。
- 增加权限控制和审计日志。
