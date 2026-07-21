# NAS-GovernanceAgent

[![NAS-GovernanceAgent CI](https://github.com/chenfuzhu/NAS-GovernanceAgent/actions/workflows/ci.yml/badge.svg)](https://github.com/chenfuzhu/NAS-GovernanceAgent/actions/workflows/ci.yml)

NAS-GovernanceAgent 是一套面向 Linux/Unix 单机环境的 NAS 文档治理 CLI。它把原始导入区视为只读数据源，完成文件盘点、指纹、文本提取、重复检测、质量门禁、版本化计划、人工审核、受控复制、本地检索和审计校验。

> **当前状态：v0.2.0，端到端功能闭环已完成，处于受控试点阶段。** 项目尚未完成真实 NAS ACL、SMB/NFS 语义、大规模负载、备份恢复和长期稳定性验证，因此不应被视为生产就绪系统。

本项目不是通用编码助手：不提供任意 Shell、通用文件读写、模型工具调用、自动删除源文件或无人值守迁移。外部 LLM 只能提供分类、命名和治理建议，不能直接修改文件或执行计划。

## 核心流程

```mermaid
flowchart LR
    A["00_raw_import<br/>只读原始资料"] --> B["扫描与快照"]
    B --> C["SHA-256 指纹<br/>文本提取与重复检测"]
    C --> D["质量门禁<br/>敏感标记"]
    D --> E["版本化治理计划<br/>03_proposals"]
    E --> F["人工 CSV 审核"]
    F --> G["dry-run 预演"]
    G -->|"显式 --apply"| H["10_managed_library<br/>受控复制"]
    G --> I["执行日志、manifest<br/>人工回滚建议"]
```

`analyze` 对原始资料只读，但会在工作区写入 SQLite inventory、缓存、计划和报告。`--apply` 的语义是复制已批准文件，不是移动、重命名或删除原始文件。

## 当前完成度

| 能力 | 状态 | 说明 |
| --- | --- | --- |
| 工作区与可复现环境 | 已实现 | `uv.lock`、Python 3.11 CI、固定目录布局 |
| 可靠盘点 | 已实现 | 路径边界、符号链接/目录环防护、排他锁、逐文件错误记录 |
| 指纹、提取与重复检测 | 已实现 | SHA-256、受限文本解析、完全重复与候选重复 |
| 质量门禁与治理报告 | 已实现 | 快照完整性、扫描/指纹/提取失败率及 15 项报告产物 |
| 版本化计划与人工审核 | 已实现 | 不可变计划快照、行版本并发校验、审核事件链 |
| dry-run 与受控复制 | 已实现 | 源/目标复核、原子单文件发布、哈希复核、执行 manifest |
| 本地检索与审计校验 | 已实现 | SQLite FTS5、受限文档默认排除、链式摘要验证 |
| 外部 LLM 增强 | 可选 | 必须显式授权；默认完全本地运行 |
| 真实 NAS 与恢复演练 | 待验证 | 尚未完成 SMB/NFS/ACL、大数据量、备份恢复和长期运行试点 |
| 企业平台能力 | 未提供 | 无认证、RBAC、双人审批、集中审计、自动备份或自动回滚 |

## 支持的文件格式

文本提取以 best-effort 方式支持：

- TXT、Markdown、CSV
- PDF
- DOCX、XLSX、PPTX

DOC、XLS、PPT 及其他格式仍会进入 inventory，但默认只做元数据盘点。解析器不提供 OCR；扫描版 PDF、加密文件、复杂 Office 对象、批注、PPTX 备注或嵌入附件可能无法完整提取。单个输入文件超过 100 MiB 会被拒绝解析，PDF 上限为 500 页，每个文件最多保存前 50,000 个提取字符。

## 工作区结构

```text
/nas/company-docs/
  00_raw_import/          # 原始导入区；治理流程不修改其中的文件
  01_inventory/           # SQLite inventory、工作区锁和过程状态
  02_analysis/            # 分析过程输出
  03_proposals/           # 盘点、质量、安全和迁移建议报告
  04_reviewed_plan/       # dry-run/apply 结果、manifest、回滚建议
  10_managed_library/     # 审核通过后唯一允许写入的正式库
```

如果 `--raw-import-dir` 指向工作区外的绝对挂载路径，目标仍必须位于当前工作区的 `10_managed_library`。所有接受 `--raw-import-dir` 的后续命令都应复用同一个值。

## 环境要求与安装

- Python 3.11 或更高版本
- [`uv`](https://docs.astral.sh/uv/)
- 支持 `fcntl` 文件锁的 Linux/Unix 环境
- 对治理工作区具有适当权限的专用低权限账户

当前项目从源码运行，尚未声明 PyPI 发布流程：

```bash
git clone https://github.com/chenfuzhu/NAS-GovernanceAgent.git
cd NAS-GovernanceAgent
uv sync --frozen --all-groups
uv run nga --help
```

在仓库内使用 `uv run nga ...`。构建 wheel 并安装到其他环境后，可直接使用 `nga ...`。

仓库的 `.python-version` 默认选择 Python 3.14；包元数据支持 Python 3.11 及以上，GitHub Actions 使用 Python 3.11 验证最低兼容基线。

### v0.2.0 改名说明

v0.2.0 是一次有意的破坏性收敛：

- 项目名：`NAS-GovernanceAgent`
- 唯一 CLI：`nga`
- Python 包：`nas_governance`
- 审计 HMAC 变量：`NAS_GOVERNANCE_AUDIT_HMAC_KEY`

旧的 `mcc`、`mcc nas` 和 `nas-governance` 命令不再提供兼容入口；升级脚本和运行环境需要同步修改。

## 五分钟本地试跑

以下示例只使用本地规则，不调用外部模型：

```bash
WS="$HOME/nas-governance-pilot"

uv run nga init --workspace "$WS"
# 将少量脱敏测试文件放入 "$WS/00_raw_import"
uv run nga analyze --workspace "$WS"
```

`analyze` 会依次执行扫描、指纹、文本提取、重复检测、质量门禁、计划生成和报告输出。它不会修改 `00_raw_import`，但会写入 `01_inventory` 和 `03_proposals`。

创建审核副本并在表格中逐项审核：

```bash
cp "$WS/03_proposals/migration_plan.csv" \
  "$WS/03_proposals/migration_plan_reviewed.csv"
```

把副本中的 `status` 改为 `approved`、`rejected`、`needs_review` 或保留 `pending`；需要时修改 `target_path`，并填写 `review_comment`。不要改动 `plan_id`、`plan_version`、`plan_item_id` 或 `row_version`。

审核副本必须位于工作区内：

```bash
uv run nga approve-plan \
  --workspace "$WS" \
  --plan-csv 03_proposals/migration_plan_reviewed.csv \
  --reviewer "reviewer@example.com"
```

先运行 dry-run：

```bash
uv run nga execute-plan --workspace "$WS"
```

只有在质量门禁通过、审核结果和 dry-run 产物已人工核对、并且独立备份已完成恢复验证后，才执行复制：

```bash
uv run nga execute-plan --workspace "$WS" --apply
```

`--reviewer` 只是写入审计记录的自由文本，本项目不会验证登录身份、角色或双人审批；是否先运行 dry-run 也是操作流程要求，不是代码强制条件。

## 外部 NAS 挂载示例

使用工作区外的只读 NAS 源时，相关阶段必须保持相同的源路径：

```bash
WS="/var/lib/nas-governance/company-docs"
RAW="/mnt/source-nas"

uv run nga init --workspace "$WS"
uv run nga analyze --workspace "$WS" --raw-import-dir "$RAW"
uv run nga execute-plan --workspace "$WS" --raw-import-dir "$RAW"
# 完成审核、备份和 dry-run 核对后：
uv run nga execute-plan --workspace "$WS" --raw-import-dir "$RAW" --apply
```

## 命令参考

| 命令 | 用途 | 是否修改原始资料 |
| --- | --- | --- |
| `nga init` | 创建推荐工作区目录 | 否 |
| `nga scan` | 只读扫描并建立快照 | 否 |
| `nga fingerprint` | 计算 SHA-256 | 否 |
| `nga extract-text` | 提取受支持格式的文本 | 否 |
| `nga detect-duplicates` | 检测完全重复和候选重复 | 否 |
| `nga generate-plan` | 生成版本化分类、命名和迁移建议 | 否 |
| `nga report` | 输出治理、质量与安全报告 | 否 |
| `nga analyze` | 执行完整盘点与规划流水线 | 否 |
| `nga approve-plan` | 导入人工审核 CSV | 否 |
| `nga execute-plan` | 默认 dry-run；加 `--apply` 后受控复制 | 仅 `--apply` 写正式库，仍不改源文件 |
| `nga rollback-plan` | 为一次 apply 生成手工回滚建议 | 否 |
| `nga search` | 检索本地 SQLite inventory | 否 |
| `nga verify-audit` | 校验主审计链和审核事件链 | 否 |

查看完整参数：

```bash
uv run nga --help
uv run nga analyze --help
uv run nga execute-plan --help
```

`fingerprint`、`extract-text`、`detect-duplicates`、`generate-plan`、`report`、`approve-plan`、`execute-plan` 和 `search` 支持可选的 `--scan-run-id`；省略时使用最新可用扫描。不要在自动化中硬编码示例 ID，应从命令输出或 SQLite 中取得真实 ID。`rollback-plan --execution-id` 同样应使用 apply 输出的真实 execution ID。

任何非零退出码都应视为失败。部分阶段失败、质量或 LLM 失败、审核行跳过、执行项失败通常返回 `2`；审计链验证失败返回 `1`；参数、安全前置条件或未处理异常也可能返回非零。自动化流程不应只匹配某一个退出码。

## 质量门禁

`analyze` 的默认阈值为：

- 扫描错误率不高于 1%；
- 指纹失败或缺失率为 0%；
- 可解析文档的提取失败或缺失率不高于 5%。

可以针对试点数据显式调整：

```bash
uv run nga analyze --workspace /nas/company-docs \
  --max-scan-error-rate 0.005 \
  --max-fingerprint-error-rate 0 \
  --max-text-extract-error-rate 0.02
```

门禁结果会写入 SQLite。`analyze` 或后续 `report` 会同时输出 `quality_gate.md`、`quality_gate.json` 和 `stage_failures.csv`；仅运行 `generate-plan` 时不会生成这些文件。门禁未通过仍可生成诊断报告，但禁止 `--apply`。

放宽阈值不是错误修复。批准计划前，应解释失败项，并抽查 inventory 与源文件数量是否一致。

## 报告产物

常用输出位于 `03_proposals`：

| 文件 | 用途 |
| --- | --- |
| `inventory_summary.md` | 文件数、大小、扩展名、解析状态和重复组概览 |
| `duplicates.csv` | 完全重复与疑似重复文件清单 |
| `unsupported_files.csv` | 不支持解析或仅做元数据盘点的文件 |
| `taxonomy_proposal.md` | 目录归属和文档类型建议 |
| `naming_rules_proposal.md` | 命名规范建议 |
| `migration_plan.csv` | 人工审核入口；初始快照另存为 `migration_plan__<plan_id>.csv` |
| `analysis_summary.json` | 机器可读盘点摘要 |
| `governance_evaluation.md` | 面向负责人审阅的治理质量评估 |
| `quality_signals.csv` | 低置信度、重复候选、仅元数据和通用文件名等逐文件信号 |
| `governance_metrics.json` | 机器可读治理指标 |
| `data_security_summary.json` | 敏感级别、脱敏和外部 LLM 授权摘要 |
| `sensitive_documents.csv` | 需要重点控制的敏感文档清单 |
| `quality_gate.md` / `.json` | 质量门禁的人读与机读结果 |
| `stage_failures.csv` | 扫描、指纹和文本提取失败明细 |

CSV 输出会中和可能被表格软件解释为公式的单元格。报告仍可能包含业务文件名、路径和摘要，不能直接上传到公共聊天、工单或公开仓库。

## 审核、执行与回滚边界

- 审核导入会校验计划身份和 `row_version`。发生并发冲突时，应重新运行 `report` 导出最新计划后再审核。
- `target_path` 必须落在 `10_managed_library` 内；相对路径以该正式库目录为基准，也可使用正式库内的绝对路径。
- apply 前会整批预检目标冲突、已有目标、源路径、目标路径和扫描 SHA-256。可预见错误会在复制前阻断整批。
- 预检通过不等于整批事务。复制是逐文件执行的；若运行期间某项失败，之前成功发布的副本可能保留，需要根据 execution journal 和 manifest 人工处置。
- 每个文件通过临时副本、`fsync`、哈希复核和硬链接发布；不支持该语义的文件系统会失败关闭。
- `backup_manifest_<mode>_<id>.json` 是执行清单，不是文件备份。项目不会自动创建离线备份。
- `rollback-plan` 只生成 `rollback_plan_execution_<id>.csv`，不会自动删除正式库文件。

生成回滚建议：

```bash
EXECUTION_ID=3  # 替换为 apply 输出的真实 execution ID
uv run nga rollback-plan \
  --workspace /nas/company-docs \
  --execution-id "$EXECUTION_ID"
```

## 可选外部 LLM

默认分析完全在本地进行。启用 LLM 前，需要在**运行命令的当前目录**创建 `.env`，或由进程环境注入变量：

```bash
cp .env.example .env
chmod 600 .env
```

主要配置优先级如下：

| 用途 | 变量 |
| --- | --- |
| API 模式 | `QWEN_API_MODE=responses` 或 `chat` |
| 模型 | `QWEN_RESPONSES_MODEL` / `QWEN_CHAT_MODEL`，其次 `QWEN_MODEL`，默认 `qwen3.7-plus` |
| API key | `QWEN_RESPONSES_API_KEY` / `QWEN_CHAT_API_KEY`，其次 `QWEN_API_KEY` |
| Base URL | `QWEN_RESPONSES_BASE_URL` / `QWEN_CHAT_BASE_URL`，其次 `QWEN_BASE_URL`，最后使用内置 endpoint |

真实进程环境变量会覆盖 `.env`。不要提交密钥；如果 endpoint 要求鉴权，就必须配置对应 API key，否则请求会以无 `Authorization` 头的方式发出并通常失败。

显式授权外发：

```bash
uv run nga analyze --workspace /nas/company-docs \
  --use-llm \
  --allow-external-llm \
  --llm-batch-size 8 \
  --llm-max-files 50
```

`--llm-batch-size` 默认为 8，范围 1–50；`--llm-max-files` 默认不限。

外发上下文经过规则脱敏，包含相对路径、文件名、stem、扩展名、大小、修改时间、MIME、解析状态、重复类型、摘要、关键词、字符数、敏感级别和脱敏计数。它不发送完整提取正文，但规则脱敏不是匿名化保证。

`confidential` 文档在显式授权后仍可能外发；`restricted` 默认跳过。只有数据政策明确允许时才使用完整命令：

```bash
uv run nga analyze --workspace /nas/company-docs \
  --use-llm \
  --allow-external-llm \
  --allow-restricted-llm
```

分类缓存保存在 SQLite。`--no-llm-cache` 只绕过缓存读取并刷新结果，不会禁止写入，也不会删除旧缓存；脱敏后的完整上下文、模型结果和错误信息都可能进入缓存。

## 本地数据、检索与审计

文本提取会把每个可解析文件最多 50,000 个字符的**未脱敏正文**、摘要和关键词写入 `01_inventory/inventory.sqlite`。因此 SQLite、报告、备份和执行产物都应按高敏资产管理，设置访问控制、保留期限和安全销毁策略。

敏感级别主要根据路径、文件名、摘要和关键词做启发式判断，不是全文 DLP，可能误报或漏报。

FTS5 本地检索默认排除 `restricted` 文档：

```bash
uv run nga search "合同 客户" --workspace /nas/company-docs
```

只有在终端环境和操作者具备相应权限时才使用：

```bash
uv run nga search "人事" \
  --workspace /nas/company-docs \
  --include-restricted
```

校验主审计链和审核事件链：

```bash
uv run nga verify-audit --workspace /nas/company-docs
```

审计记录使用可检测篡改的链式摘要，不是外部不可变审计。默认 SHA 链可被拥有数据库和程序权限的攻击者重算；生产试点应通过秘密管理系统向**进程环境**注入：

```bash
export NAS_GOVERNANCE_AUDIT_HMAC_KEY="<secret-from-secret-manager>"
export NAS_GOVERNANCE_AUDIT_HMAC_KEY_ID="<optional-key-id>"
```

Qwen 的 `.env` 读取逻辑不会自动加载这两个审计变量。验证历史 HMAC 记录时必须保留匹配密钥；当前实现不保存历史密钥，也没有自动轮换或外部锚点。

## 已知限制与生产前要求

- 当前是本地 Python CLI + SQLite + `fcntl` 工作区锁，不是多用户或分布式服务。
- 尚未在真实 SMB/NFS/ACL 环境验证 `chmod`、`fsync`、锁和硬链接语义。
- 只有 1,000 个小型 TXT 文件的合成性能冒烟测试，没有大目录、大文件、并发负载或长期稳定性基准。
- 不提供 OCR、反病毒、内容无害化或 Office/PDF 强沙箱。
- 不提供身份认证、RBAC、双人审批或集中式审计。
- 不自动备份，不保证批量 apply 全有或全无，也不自动执行回滚。
- POSIX `0600/0700` 是尽力设置，不能替代 NAS 侧 ACL、快照和存储管理员控制。

首次接入真实资料前，至少应完成：专用低权限账户、源目录只读 ACL、正式库最小写权限、离线备份与恢复演练、去敏小样本试跑、dry-run 人工抽查、解析隔离、恶意软件扫描、磁盘与错误率监控，以及审计/manifest 外部归档。

完整威胁模型和上线检查见 [SECURITY.md](SECURITY.md)。

## 项目结构

```text
nas_governance/
  models/                 # 纯文本 OpenAI-compatible 模型适配器
  nas/
    cli.py                # nga 命令入口
    scanner.py            # 只读扫描与快照
    fingerprint.py        # SHA-256 指纹
    text_extract.py       # 受限文本提取
    duplicates.py         # 重复检测
    quality.py            # 质量门禁
    planner.py            # 规则与 LLM 治理计划
    versioned_plans.py    # 计划版本与审核事件链
    governance.py         # 审核、dry-run、apply、回滚建议
    reports.py            # Markdown/CSV/JSON 报告
    search.py             # SQLite FTS5 检索
    security.py           # 脱敏、敏感级别和链式摘要
tests/                    # CLI、扫描安全、模型、审核、执行与检索测试
```

## 开发与验证

提交前运行与 CI 一致的检查：

```bash
uv sync --frozen --all-groups
uv run ruff check .
uv run mypy nas_governance
uv run pytest -W error \
  --cov=nas_governance \
  --cov-report=term-missing
uv lock --check
```

覆盖率门槛为 75%。构建与入口验证：

```bash
uv build
uv run nga --help
```

## 后续方向

- 在真实 Linux NAS/ACL 环境完成小样本试点、负载测试和恢复演练。
- 接入企业身份、分级授权、双人审批、集中密钥和外部不可变审计。
- 增加恶意文件扫描、OCR、更多格式隔离解析和大规模增量索引。
- 提供经过验证的备份/恢复流程与可控的自动化回滚机制。
- 在稳定目录规范之上扩展日常入库、版本关系和自然语言检索。
