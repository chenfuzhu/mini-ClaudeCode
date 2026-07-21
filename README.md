# NAS-GovernanceAgent

NAS-GovernanceAgent 专用于 Linux NAS 存量文档盘点、治理规划、人工审核与受控复制。当前实现是一套本地 Python CLI：它把原始导入区视为只读数据源，先生成完整盘点快照和可审查计划，再由人员批准，最后才允许显式复制到正式库。

本项目不提供通用编码助手、任意 Shell、通用文件读写或模型工具调用能力。外部 LLM 只参与 NAS 文档分类、命名和治理建议生成，不能直接修改源文件或执行计划。

> 当前版本已经覆盖 Phase 1 到受控执行的主要链路，但仍是内部试点级工具，不应被视为无需配置即可投入生产的成品。首次接入真实 NAS 前，请完成权限设计、离线备份、小样本试跑、人工抽查和恢复演练。

## 已实现能力

本轮按七个阶段完成了工程与安全加固：

1. **可复现基线**：项目由 Git 管理，使用 `uv.lock` 固定依赖，并提供 Python 3.11 CI。
2. **可靠盘点**：SQLite 连接自动关闭；扫描、指纹、提取和报告任务使用工作区排他锁；扫描会记录逐文件错误和完成状态，并拒绝符号链接越界、目录环和不完整快照。
3. **受控执行**：执行前重新校验源路径、目标路径和扫描时 SHA-256；检测计划内目标冲突及已存在目标；复制采用临时文件、`fsync`、哈希复核和原子发布，不移动或删除原始文件。
4. **质量门禁**：检查扫描完成状态、快照完整性、扫描错误率、指纹缺失率和文本提取失败率。门禁未通过时仍可产出报告供排错，但禁止 `--apply`。
5. **可审计审核**：每次生成不可变计划快照，计划项带版本号；审核 CSV 支持修改正式库内的目标路径、填写审核意见并使用行版本做并发冲突校验；审核人与事件进入防篡改链。
6. **数据安全**：对邮箱、手机号、证件号、凭据和账号等常见敏感信息做规则脱敏与敏感级别标记；外部 LLM 必须显式授权；受限文档默认不外发、不出现在本地搜索结果中；数据库和报告尽力设置为仅当前用户可读写。
7. **检索与验证**：使用 SQLite FTS5 检索路径、摘要、关键词和计划目标；重复检测区分完全重复和候选重复；测试覆盖扫描安全、分类、检索、质量门禁、审核、执行与性能边界。

支持的文本提取格式包括 TXT、Markdown、CSV、PDF、DOCX、XLSX 和 PPTX。旧版 DOC、XLS、PPT 及其他格式仍会进入 inventory，但默认只做元数据盘点。

## 工作区结构

```text
/nas/company-docs/
  00_raw_import/          # 原始导入区；扫描和执行均把它视为只读源
  01_inventory/           # SQLite inventory、锁和过程状态
  02_analysis/            # 分析过程输出
  03_proposals/           # 盘点、质量、安全与迁移建议报告
  04_reviewed_plan/       # 每次 dry-run/apply 的报告、manifest、回滚建议
  10_managed_library/     # 审核通过后唯一允许写入的正式库
```

如果 `--raw-import-dir` 使用绝对路径挂载外部 NAS 源，执行阶段仍会严格把该目录作为允许的源边界；目标始终必须位于当前工作区的 `10_managed_library`。

## 环境要求与安装

- Python 3.11 或更高版本
- [`uv`](https://docs.astral.sh/uv/)（推荐）
- 运行账户对工作区有适当权限；生产 NAS 应使用专用低权限账户

```bash
uv sync --frozen --all-groups
uv run nga --help
```

## 快速开始

初始化工作区：

```bash
uv run nga init --workspace /nas/company-docs
```

把待治理资料放入 `00_raw_import` 后，先运行不调用外部模型的完整分析：

```bash
uv run nga analyze --workspace /nas/company-docs
```

这条命令依次执行扫描、SHA-256 指纹、文本提取、重复检测、质量门禁、计划生成和报告输出。分析阶段不会复制、移动、重命名或删除原始资料。

也可以单独运行各阶段：

```bash
uv run nga scan -w /nas/company-docs
uv run nga fingerprint -w /nas/company-docs --scan-run-id 1
uv run nga extract-text -w /nas/company-docs --scan-run-id 1
uv run nga detect-duplicates -w /nas/company-docs --scan-run-id 1
uv run nga generate-plan -w /nas/company-docs --scan-run-id 1
uv run nga report -w /nas/company-docs --scan-run-id 1
```

多条写数据库或生成报告的命令不会在同一工作区并发执行。遇到排他锁错误时，应先确认是否确有另一个进程运行，不要直接删除锁文件规避检查。

扫描、指纹、提取、LLM 规划、审核导入、质量门禁或执行只要出现部分失败，CLI 会保留诊断数据并以退出码 `2` 结束；自动化流程必须检查退出码，不能只判断是否生成了报告。

## 质量门禁

`analyze` 的默认阈值为：

- 扫描错误率不高于 1%；
- 指纹失败或缺失率为 0%；
- 可解析文档的提取失败或缺失率不高于 5%。

可以针对试点数据显式调整：

```bash
uv run nga analyze -w /nas/company-docs \
  --max-scan-error-rate 0.005 \
  --max-fingerprint-error-rate 0 \
  --max-text-extract-error-rate 0.02
```

质量门禁结果写入 SQLite，同时输出 `quality_gate.md`、`quality_gate.json` 和 `stage_failures.csv`。阈值变宽不是错误修复；在批准计划前，应解释每个失败项并抽查 inventory 与源文件数量是否一致。

## 报告

常用输出位于 `03_proposals`：

| 文件 | 用途 |
| --- | --- |
| `inventory_summary.md` | 文件数、大小、扩展名、解析状态和重复组概览 |
| `duplicates.csv` | 完全重复与疑似重复文件清单 |
| `unsupported_files.csv` | 不支持解析或仅做元数据盘点的文件 |
| `taxonomy_proposal.md` | 目录归属和文档类型建议 |
| `naming_rules_proposal.md` | 命名规范建议 |
| `migration_plan.csv` | 带计划、计划项和行版本信息的人工审核入口；初始快照另存为 `migration_plan__<plan_id>.csv` |
| `analysis_summary.json` | 机器可读盘点摘要 |
| `governance_evaluation.md` | 面向负责人审阅的治理质量评估 |
| `quality_signals.csv` | 低置信度、重复候选、仅元数据、通用文件名等逐文件信号 |
| `governance_metrics.json` | 机器可读治理指标 |
| `data_security_summary.json` | 敏感级别、脱敏统计与外部 LLM 授权事件摘要 |
| `sensitive_documents.csv` | 需要重点控制的敏感文档清单 |
| `quality_gate.md` / `.json` | 质量门禁的人读与机读结果 |
| `stage_failures.csv` | 扫描、指纹和文本提取失败明细 |

CSV 输出会中和可能被表格软件解释为公式的单元格。报告仍可能包含业务文件名、路径和摘要，因此必须按敏感数据管理，不能直接上传到公共工单或聊天系统。

## 人工审核与受控执行

1. 复制一份 `03_proposals/migration_plan.csv` 作为审核工作副本。
2. 逐项检查来源、目标、置信度、敏感级别和重复信号。
3. 把 `status` 改为 `approved`、`rejected`、`needs_review` 或保留 `pending`；需要时修改目标路径，并在 `review_comment` 填写依据。不要改动 `plan_id`、`plan_version`、`plan_item_id` 或 `row_version`。
4. 导入审核结果并记录审核人：

```bash
uv run nga approve-plan \
  --workspace /nas/company-docs \
  --plan-csv 03_proposals/migration_plan.csv \
  --reviewer "reviewer@example.com"
```

导入时会校验计划身份和行版本；如果计划已被他人更新，应重新导出并审核，而不是覆盖新版本。只要有一行被跳过，已通过的行仍会保留，但命令以非零状态退出，便于自动化流程阻止后续执行。

先做执行预演：

```bash
uv run nga execute-plan --workspace /nas/company-docs
```

确认 `04_reviewed_plan/execution_dry-run_<id>.csv` 与对应 manifest 无误、质量门禁通过且备份可恢复后，才显式复制：

```bash
uv run nga execute-plan --workspace /nas/company-docs --apply
```

如果扫描使用了工作区外的绝对源目录，预演和正式执行必须传入同一个边界：

```bash
uv run nga execute-plan -w /nas/company-docs \
  --raw-import-dir /mnt/source-nas \
  --apply
```

`--apply` 只复制 `approved` 项到正式库。每个源文件都会与扫描时 SHA-256 比较；路径越界、符号链接逃逸、源文件变化、目标已存在或多个计划项指向同一目标都会使整批 apply 在复制前停止，避免可预见的部分迁移。每次运行生成独立的执行 CSV 和 `backup_manifest_<mode>_<id>.json`，不会静默覆盖历史产物。

生成某次 apply 的人工回滚建议：

```bash
uv run nga rollback-plan -w /nas/company-docs --execution-id 3
```

此命令只生成 `rollback_plan_execution_3.csv`，不会自动删除正式库文件。执行任何回滚前仍须核对 manifest、目标哈希和当前业务状态。

## 可选外部 LLM

默认分析完全在本地进行。`--use-llm` 会把脱敏后的文件名、相对路径、摘要、关键词和统计特征发送给已配置的外部模型，因此必须同时显式确认：

```bash
uv run nga analyze -w /nas/company-docs \
  --use-llm \
  --allow-external-llm \
  --llm-max-files 50
```

标记为 `restricted` 的文档默认不会发送。只有在数据政策明确允许时，才可额外增加：

```bash
--allow-restricted-llm
```

该参数必须与 `--use-llm --allow-external-llm` 同时使用。规则脱敏不是匿名化保证，启用前仍需评估模型供应商、数据驻留、保留策略和传输内容。

项目内置 `qwen3.7-plus` 的 OpenAI-compatible preset，可在仓库根目录创建未纳入 Git 的 `.env`：

```bash
cp .env.example .env
chmod 600 .env
```

主要变量为 `QWEN_API_MODE`、`QWEN_RESPONSES_API_KEY`、`QWEN_RESPONSES_BASE_URL`、`QWEN_CHAT_API_KEY` 和 `QWEN_CHAT_BASE_URL`。不要提交真实密钥。分类缓存存于 inventory；如需绕过缓存读取并刷新结果：

```bash
uv run nga generate-plan -w /nas/company-docs \
  --use-llm --allow-external-llm --no-llm-cache
```

## 本地检索与审计校验

FTS5 本地检索默认排除 `restricted` 文档：

```bash
uv run nga search "合同 客户" -w /nas/company-docs
```

只有在当前终端环境和操作者都具备权限时才使用：

```bash
uv run nga search "人事" -w /nas/company-docs --include-restricted
```

校验主审计链和计划审核事件链：

```bash
uv run nga verify-audit --workspace /nas/company-docs
```

审计链能暴露记录改写、链中断和多数中间记录删除，但数据库尾部截断仍需依靠外部锚点、备份或只写日志发现。设置 `NAS_GOVERNANCE_AUDIT_HMAC_KEY` 可让新记录使用 HMAC；已有 SHA 链仍可继续校验，新记录会写入算法版本和派生 `key_id`。生产环境应通过独立秘密管理系统注入并稳定保管。当前实现不保存历史密钥，也不提供自动轮换流程；轮换前必须先设计旧密钥保留和迁移方案。

## 安全边界

- 原始导入区不会被治理执行修改；当前 apply 语义是“受控复制”，不是移动或删除。
- 外部模型只接收经过策略筛选和规则脱敏的 NAS 分类上下文；模型接口不提供工具调用、Shell 或通用文件写入能力。
- 所有模型建议必须进入版本化计划、质量门禁和人工审核链；只有显式 `--apply` 才能复制已批准项目。
- Office 压缩包、PDF 和文本提取设有体积、页数、成员大小和压缩比边界，但解析不可信文档仍应在隔离主机或容器中进行。
- POSIX `0600/0700` 是尽力设置；某些 NAS、ACL、SMB 或 NFS 挂载不会完整遵循 chmod，必须由存储侧再配置访问控制。
- 当前项目没有用户认证、集中式授权、恶意软件扫描、自动备份、远程审计汇聚或无人值守回滚。

更完整的威胁模型和上线检查见 [SECURITY.md](SECURITY.md)。

## 开发与验证

提交前运行与 CI 一致的检查：

```bash
uv sync --frozen --all-groups
uv run ruff check .
uv run mypy nas_governance
uv run pytest -W error --cov=nas_governance --cov-report=term-missing
```

覆盖率门槛为 75%。也可以做最小构建验证：

```bash
uv build
uv run nga --help
```

## 后续方向

- 在真实 NAS/ACL 环境进行试点、负载测试、备份与恢复演练。
- 接入企业身份、分级授权、集中密钥和外部不可变审计存储。
- 增加恶意文件扫描、更多格式隔离解析与大规模增量索引。
- 在稳定目录规范之上扩展日常入库、版本关系和自然语言检索。
