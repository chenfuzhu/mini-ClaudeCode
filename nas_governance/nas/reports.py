import csv
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, latest_scan_run_id, log_audit
from nas_governance.nas.locking import workspace_locked
from nas_governance.nas.quality import (
    QualityGateResult,
    evaluate_quality_gate,
    write_quality_reports,
)
from nas_governance.nas.security import ensure_private_file, sanitize_csv_cell
from nas_governance.nas.versioned_plans import latest_plan


@dataclass(frozen=True)
class ReportSummary:
    scan_run_id: int
    report_paths: list[Path]


@workspace_locked("report")
def generate_reports(
    config: NasConfig,
    scan_run_id: int | None = None,
    quality_gate: QualityGateResult | None = None,
) -> ReportSummary:
    config.ensure_output_dirs()
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        if quality_gate is not None and quality_gate.scan_run_id != resolved_scan_run_id:
            raise ValueError(
                "质量门禁结果与报告的 scan_run_id 不一致: "
                f"{quality_gate.scan_run_id} != {resolved_scan_run_id}"
            )
        resolved_quality_gate = quality_gate or evaluate_quality_gate(
            connection,
            config,
            resolved_scan_run_id,
        )
        report_paths = [
            write_inventory_summary(connection, config, resolved_scan_run_id),
            write_duplicates_csv(connection, config, resolved_scan_run_id),
            write_unsupported_csv(connection, config, resolved_scan_run_id),
            write_taxonomy_proposal(connection, config, resolved_scan_run_id),
            write_naming_rules_proposal(config),
            write_migration_plan_csv(connection, config, resolved_scan_run_id),
            write_analysis_summary_json(connection, config, resolved_scan_run_id),
            write_governance_evaluation(connection, config, resolved_scan_run_id),
            write_quality_signals_csv(connection, config, resolved_scan_run_id),
            write_governance_metrics_json(connection, config, resolved_scan_run_id),
            write_data_security_summary(connection, config, resolved_scan_run_id),
            write_sensitive_documents_csv(connection, config, resolved_scan_run_id),
            *write_quality_reports(connection, config, resolved_quality_gate),
        ]
        connection.execute(
            """
            UPDATE scan_runs
            SET report_paths_json = ?
            WHERE id = ?
            """,
            (
                json.dumps(
                    [str(path) for path in report_paths],
                    ensure_ascii=False,
                ),
                resolved_scan_run_id,
            ),
        )
        log_audit(
            connection=connection,
            command="report",
            args={
                "workspace": str(config.workspace),
                "scan_run_id": resolved_scan_run_id,
            },
            status="success",
            processed_count=len(report_paths),
            failed_count=0,
            report_paths=[str(path) for path in report_paths],
            message="完成治理报告输出。",
        )

    return ReportSummary(
        scan_run_id=resolved_scan_run_id,
        report_paths=report_paths,
    )


def write_inventory_summary(connection, config: NasConfig, scan_run_id: int) -> Path:
    files = connection.execute(
        "SELECT * FROM files WHERE scan_run_id = ?",
        (scan_run_id,),
    ).fetchall()
    total_size = sum(int(row["size_bytes"]) for row in files)
    by_ext = Counter(str(row["suffix"]) or "<none>" for row in files)
    parseable = sum(int(row["is_parseable"]) for row in files)
    unsupported = len(files) - parseable
    duplicates = connection.execute(
        """
        SELECT group_type, COUNT(*) AS count
        FROM duplicate_groups
        WHERE scan_run_id = ?
        GROUP BY group_type
        """,
        (scan_run_id,),
    ).fetchall()
    duplicate_counts = {
        str(row["group_type"]): int(row["count"])
        for row in duplicates
    }

    path = config.output_reports_dir / "inventory_summary.md"
    lines = [
        "# NAS 资料盘点摘要",
        "",
        f"- Scan Run ID: {scan_run_id}",
        f"- 文件总数: {len(files)}",
        f"- 总大小: {total_size} bytes",
        f"- 可解析文件: {parseable}",
        f"- 仅元数据盘点文件: {unsupported}",
        f"- 完全重复组: {duplicate_counts.get('exact', 0)}",
        f"- 疑似重复组: {duplicate_counts.get('suspected', 0)}",
        "",
        "## 扩展名分布",
        "",
    ]
    for suffix, count in by_ext.most_common():
        lines.append(f"- `{suffix}`: {count}")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ensure_private_file(path)
    return path


def write_duplicates_csv(connection, config: NasConfig, scan_run_id: int) -> Path:
    path = config.output_reports_dir / "duplicates.csv"
    rows = connection.execute(
        """
        SELECT
            dg.group_type,
            dg.confidence,
            dg.group_key,
            dg.reason,
            dgm.role,
            f.relative_path,
            f.size_bytes,
            fh.hexdigest AS sha256
        FROM duplicate_groups dg
        JOIN duplicate_group_members dgm ON dgm.group_id = dg.id
        JOIN files f ON f.id = dgm.file_id
        LEFT JOIN file_hashes fh ON fh.file_id = f.id
            AND fh.algorithm = 'sha256'
        WHERE dg.scan_run_id = ?
        ORDER BY dg.id, f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()
    write_csv(
        path,
        [
            "group_type",
            "confidence",
            "group_key",
            "reason",
            "role",
            "relative_path",
            "size_bytes",
            "sha256",
        ],
        rows,
    )
    return path


def write_unsupported_csv(connection, config: NasConfig, scan_run_id: int) -> Path:
    path = config.output_reports_dir / "unsupported_files.csv"
    rows = connection.execute(
        """
        SELECT relative_path, suffix, size_bytes, parser_status, mime_type
        FROM files
        WHERE scan_run_id = ?
          AND is_parseable = 0
        ORDER BY relative_path
        """,
        (scan_run_id,),
    ).fetchall()
    write_csv(
        path,
        [
            "relative_path",
            "suffix",
            "size_bytes",
            "parser_status",
            "mime_type",
        ],
        rows,
    )
    return path


def write_taxonomy_proposal(connection, config: NasConfig, scan_run_id: int) -> Path:
    path = config.output_reports_dir / "taxonomy_proposal.md"
    owner_counts = connection.execute(
        """
        SELECT suggested_owner, COUNT(*) AS count
        FROM classification_suggestions cs
        JOIN files f ON f.id = cs.file_id
        WHERE f.scan_run_id = ?
        GROUP BY suggested_owner
        ORDER BY count DESC, suggested_owner
        """,
        (scan_run_id,),
    ).fetchall()
    type_counts = connection.execute(
        """
        SELECT suggested_doc_type, COUNT(*) AS count
        FROM classification_suggestions cs
        JOIN files f ON f.id = cs.file_id
        WHERE f.scan_run_id = ?
        GROUP BY suggested_doc_type
        ORDER BY count DESC, suggested_doc_type
        """,
        (scan_run_id,),
    ).fetchall()
    lines = [
        "# 目录结构建议",
        "",
        "建议第一版正式库目录采用：",
        "",
        "```text",
        "10_managed_library/",
        "  归属/",
        "    文档类型/",
        "      年份/",
        "        YYYY-MM-DD__归属__文档类型__主题__版本.ext",
        "```",
        "",
        "## 归属候选",
        "",
    ]
    for row in owner_counts:
        lines.append(f"- {row['suggested_owner']}: {row['count']}")

    lines.extend(["", "## 文档类型候选", ""])
    for row in type_counts:
        lines.append(f"- {row['suggested_doc_type']}: {row['count']}")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ensure_private_file(path)
    return path


def write_naming_rules_proposal(config: NasConfig) -> Path:
    path = config.output_reports_dir / "naming_rules_proposal.md"
    lines = [
        "# 命名规范建议",
        "",
        "建议默认命名格式：",
        "",
        "```text",
        "YYYY-MM-DD__归属__文档类型__主题__版本.ext",
        "```",
        "",
        "## 字段说明",
        "",
        "- `YYYY-MM-DD`: 优先使用文档日期，缺失时使用文件修改日期。",
        "- `归属`: 部门、项目、客户或原始路径第一层。",
        "- `文档类型`: contracts、finance、meetings、plans、requirements、design、reports、general。",
        "- `主题`: 来自原文件名或内容摘要的简短主题。",
        "- `版本`: 第一轮统一使用 `v1`，后续通过人工审核修正。",
        "",
        "## 治理原则",
        "",
        "- 第一阶段只生成建议，不直接改名。",
        "- 低置信度、重复文件、仅元数据文件必须人工确认。",
        "- 正式执行前需要检查路径冲突和权限风险。",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ensure_private_file(path)
    return path


def write_migration_plan_csv(connection, config: NasConfig, scan_run_id: int) -> Path:
    path = config.output_reports_dir / "migration_plan.csv"
    plan = latest_plan(connection, scan_run_id)
    if plan is None:
        raise RuntimeError(
            f"扫描 {scan_run_id} 尚无版本化计划，请先运行 generate-plan。"
        )
    rows = connection.execute(
        """
        SELECT
            gp.plan_id,
            gp.plan_version,
            gpi.id AS plan_item_id,
            gpi.row_version,
            gpi.relative_path,
            gpi.source_path,
            gpi.source_sha256,
            gpi.target_path,
            gpi.suggested_filename,
            gpi.status,
            gpi.confidence,
            gpi.needs_review,
            gpi.reason,
            COALESCE(gpi.reviewer, '') AS reviewer,
            COALESCE(gpi.review_comment, '') AS review_comment,
            COALESCE(gpi.reviewed_at, '') AS reviewed_at
        FROM governance_plan_items gpi
        JOIN governance_plans gp ON gp.plan_id = gpi.plan_id
        WHERE gpi.plan_id = ?
        ORDER BY gpi.relative_path
        """,
        (str(plan["plan_id"]),),
    ).fetchall()
    fieldnames = [
        "plan_id",
        "plan_version",
        "plan_item_id",
        "row_version",
        "relative_path",
        "source_path",
        "source_sha256",
        "target_path",
        "suggested_filename",
        "status",
        "confidence",
        "needs_review",
        "reason",
        "reviewer",
        "review_comment",
        "reviewed_at",
    ]
    write_csv(path, fieldnames, rows)
    archive_path = (
        config.output_reports_dir
        / f"migration_plan__{plan['plan_id']}.csv"
    )
    if not archive_path.exists():
        write_csv(archive_path, fieldnames, rows)
    return path


def write_analysis_summary_json(connection, config: NasConfig, scan_run_id: int) -> Path:
    path = config.output_reports_dir / "analysis_summary.json"
    counts = connection.execute(
        """
        SELECT
            COUNT(*) AS file_count,
            COALESCE(SUM(size_bytes), 0) AS total_size,
            SUM(is_parseable) AS parseable_count
        FROM files
        WHERE scan_run_id = ?
        """,
        (scan_run_id,),
    ).fetchone()
    duplicate_count = connection.execute(
        """
        SELECT COUNT(*) AS count
        FROM duplicate_groups
        WHERE scan_run_id = ?
        """,
        (scan_run_id,),
    ).fetchone()
    payload = {
        "scan_run_id": scan_run_id,
        "file_count": int(counts["file_count"]),
        "total_size": int(counts["total_size"]),
        "parseable_count": int(counts["parseable_count"] or 0),
        "metadata_only_count": int(counts["file_count"])
        - int(counts["parseable_count"] or 0),
        "duplicate_group_count": int(duplicate_count["count"]),
    }
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    ensure_private_file(path)
    return path


def write_governance_evaluation(
    connection,
    config: NasConfig,
    scan_run_id: int,
) -> Path:
    metrics = collect_governance_metrics(connection, scan_run_id)
    path = config.output_reports_dir / "governance_evaluation.md"
    lines = [
        "# 治理评估报告",
        "",
        f"- Scan Run ID: {scan_run_id}",
        f"- 文件总数: {metrics['file_count']}",
        f"- 已生成迁移建议: {metrics['proposal_count']}",
        f"- 需要人工复核: {metrics['needs_review_count']}",
        f"- 自动建议通过率: {metrics['auto_ready_rate']:.1%}",
        f"- 平均置信度: {metrics['average_confidence']:.2f}",
        f"- LLM 缓存成功数: {metrics['llm_cache_success_count']}",
        f"- 最近 LLM 请求数: {metrics['latest_llm_requests']}",
        f"- 最近 LLM 缓存命中数: {metrics['latest_llm_cache_hits']}",
        "",
        "## 置信度分布",
        "",
    ]
    for bucket, count in metrics["confidence_buckets"].items():
        lines.append(f"- {bucket}: {count}")

    lines.extend(["", "## 质量信号", ""])
    for signal, count in metrics["quality_signal_counts"].items():
        lines.append(f"- {signal}: {count}")

    lines.extend(["", "## 归属分布", ""])
    for owner, count in metrics["owner_counts"].items():
        lines.append(f"- {owner}: {count}")

    lines.extend(["", "## 文档类型分布", ""])
    for doc_type, count in metrics["doc_type_counts"].items():
        lines.append(f"- {doc_type}: {count}")

    lines.extend(
        [
            "",
            "## 建议解读",
            "",
            "- `需要人工复核` 高，通常说明原始文件名、个人目录、重复文件或仅元数据文件较多。",
            "- `归属分布` 过散，说明正式库可能不适合直接按员工电脑目录作为归属。",
            "- `general` 占比过高，说明命名和摘要不足，需要补充业务规则或人工样本。",
            "- LLM 缓存命中高，说明可重复试跑报告而不重复消耗模型调用。",
        ]
    )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ensure_private_file(path)
    return path


def write_quality_signals_csv(connection, config: NasConfig, scan_run_id: int) -> Path:
    path = config.output_reports_dir / "quality_signals.csv"
    rows = collect_quality_signal_rows(connection, scan_run_id)
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "relative_path",
                "confidence",
                "needs_review",
                "quality_signals",
                "suggested_owner",
                "suggested_doc_type",
                "suggested_filename",
                "proposal_reason",
            ],
        )
        writer.writeheader()
        writer.writerows(
            {
                field: sanitize_csv_cell(row.get(field))
                for field in writer.fieldnames
            }
            for row in rows
        )
    ensure_private_file(path)
    return path


def write_governance_metrics_json(
    connection,
    config: NasConfig,
    scan_run_id: int,
) -> Path:
    path = config.output_reports_dir / "governance_metrics.json"
    payload = collect_governance_metrics(connection, scan_run_id)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    ensure_private_file(path)
    return path


def write_data_security_summary(
    connection,
    config: NasConfig,
    scan_run_id: int,
) -> Path:
    path = config.output_reports_dir / "data_security_summary.json"
    rows = connection.execute(
        """
        SELECT ds.sensitivity_level, COUNT(*) AS count,
               COALESCE(SUM(ds.redaction_count), 0) AS redactions
        FROM document_security ds
        JOIN files f ON f.id = ds.file_id
        WHERE f.scan_run_id = ?
        GROUP BY ds.sensitivity_level
        ORDER BY ds.sensitivity_level
        """,
        (scan_run_id,),
    ).fetchall()
    consent = connection.execute(
        """
        SELECT id, created_at, actor, model_identity, prompt_version,
               allow_restricted, eligible_file_count, redacted_metadata_only
        FROM llm_consent_events
        WHERE scan_run_id = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (scan_run_id,),
    ).fetchone()
    consent_count = int(connection.execute(
        "SELECT COUNT(*) FROM llm_consent_events WHERE scan_run_id = ?",
        (scan_run_id,),
    ).fetchone()[0])
    payload = {
        "scan_run_id": scan_run_id,
        "sensitivity_counts": {
            str(row["sensitivity_level"]): int(row["count"])
            for row in rows
        },
        "redaction_count": sum(int(row["redactions"]) for row in rows),
        "external_llm_default": "deny_restricted",
        "external_llm_consent_event_count": consent_count,
        "latest_external_llm_consent": dict(consent) if consent else None,
    }
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    ensure_private_file(path)
    return path


def write_sensitive_documents_csv(
    connection,
    config: NasConfig,
    scan_run_id: int,
) -> Path:
    path = config.output_reports_dir / "sensitive_documents.csv"
    rows = connection.execute(
        """
        SELECT
            f.relative_path,
            ds.sensitivity_level,
            ds.redaction_count,
            ds.redaction_categories_json,
            ds.external_llm_allowed AS persistent_external_llm_allowlist
        FROM document_security ds
        JOIN files f ON f.id = ds.file_id
        WHERE f.scan_run_id = ?
          AND ds.sensitivity_level IN ('confidential', 'restricted')
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()
    write_csv(
        path,
        [
            "relative_path",
            "sensitivity_level",
            "redaction_count",
            "redaction_categories_json",
            "persistent_external_llm_allowlist",
        ],
        rows,
    )
    return path


def collect_governance_metrics(connection, scan_run_id: int) -> dict:
    file_count = scalar_int(
        connection,
        "SELECT COUNT(*) FROM files WHERE scan_run_id = ?",
        (scan_run_id,),
    )
    proposal_rows = connection.execute(
        """
        SELECT
            f.id AS file_id,
            f.relative_path,
            f.is_parseable,
            f.parser_status,
            mp.confidence,
            mp.needs_review,
            mp.reason,
            cs.suggested_owner,
            cs.suggested_doc_type
        FROM files f
        LEFT JOIN migration_proposals mp ON mp.file_id = f.id
        LEFT JOIN classification_suggestions cs ON cs.file_id = f.id
        WHERE f.scan_run_id = ?
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()
    duplicate_file_ids = duplicate_file_id_set(connection, scan_run_id)
    confidences = [
        float(row["confidence"])
        for row in proposal_rows
        if row["confidence"] is not None
    ]
    proposal_count = len(confidences)
    needs_review_count = sum(
        1
        for row in proposal_rows
        if int(row["needs_review"] or 0)
    )
    owner_counts = Counter(
        str(row["suggested_owner"] or "unknown")
        for row in proposal_rows
        if row["suggested_owner"] is not None
    )
    doc_type_counts = Counter(
        str(row["suggested_doc_type"] or "unknown")
        for row in proposal_rows
        if row["suggested_doc_type"] is not None
    )
    confidence_buckets = Counter(
        confidence_bucket(confidence)
        for confidence in confidences
    )
    quality_signal_counts: Counter[str] = Counter()
    for row in proposal_rows:
        signals = infer_quality_signals(row, duplicate_file_ids)
        for signal in signals:
            quality_signal_counts[signal] += 1

    latest_llm = latest_llm_audit_metrics(connection, scan_run_id)
    llm_cache_success_count = scalar_int(
        connection,
        """
        SELECT COUNT(*)
        FROM llm_classification_cache
        WHERE status = 'success'
        """,
        (),
    )

    return {
        "scan_run_id": scan_run_id,
        "file_count": file_count,
        "proposal_count": proposal_count,
        "needs_review_count": needs_review_count,
        "auto_ready_count": max(proposal_count - needs_review_count, 0),
        "auto_ready_rate": (
            (proposal_count - needs_review_count) / proposal_count
            if proposal_count
            else 0.0
        ),
        "average_confidence": (
            sum(confidences) / len(confidences)
            if confidences
            else 0.0
        ),
        "confidence_buckets": ordered_counter_dict(
            confidence_buckets,
            ["0.90-1.00", "0.75-0.89", "0.60-0.74", "0.00-0.59"],
        ),
        "quality_signal_counts": dict(quality_signal_counts.most_common()),
        "owner_counts": dict(owner_counts.most_common()),
        "doc_type_counts": dict(doc_type_counts.most_common()),
        "llm_cache_success_count": llm_cache_success_count,
        "latest_llm_requests": latest_llm["requests"],
        "latest_llm_cache_hits": latest_llm["cache_hits"],
        "latest_llm_failures": latest_llm["failures"],
        "latest_llm_skipped": latest_llm["skipped"],
    }


def collect_quality_signal_rows(connection, scan_run_id: int) -> list[dict[str, object]]:
    duplicate_file_ids = duplicate_file_id_set(connection, scan_run_id)
    rows = connection.execute(
        """
        SELECT
            f.id AS file_id,
            f.relative_path,
            f.is_parseable,
            f.parser_status,
            mp.confidence,
            mp.needs_review,
            mp.reason AS proposal_reason,
            mp.suggested_filename,
            cs.suggested_owner,
            cs.suggested_doc_type
        FROM files f
        LEFT JOIN migration_proposals mp ON mp.file_id = f.id
        LEFT JOIN classification_suggestions cs ON cs.file_id = f.id
        WHERE f.scan_run_id = ?
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()

    result: list[dict[str, object]] = []
    for row in rows:
        signals = infer_quality_signals(row, duplicate_file_ids)
        result.append({
            "relative_path": row["relative_path"],
            "confidence": row["confidence"],
            "needs_review": row["needs_review"],
            "quality_signals": "; ".join(signals),
            "suggested_owner": row["suggested_owner"],
            "suggested_doc_type": row["suggested_doc_type"],
            "suggested_filename": row["suggested_filename"],
            "proposal_reason": row["proposal_reason"],
        })
    return result


def infer_quality_signals(row, duplicate_file_ids: set[int]) -> list[str]:
    signals: list[str] = []
    confidence = row["confidence"]
    reason_text = str(
        optional_row_value(row, "reason")
        or optional_row_value(row, "proposal_reason")
        or ""
    )
    relative_path = str(row["relative_path"])

    if int(row["needs_review"] or 0):
        signals.append("proposal_marked_review")
    if confidence is None or float(confidence) < 0.65:
        signals.append("low_confidence")
    if not int(row["is_parseable"] or 0):
        signals.append(str(row["parser_status"] or "metadata_only"))
    if int(row["file_id"]) in duplicate_file_ids:
        signals.append("duplicate_candidate")
    if "LLM 失败" in reason_text:
        signals.append("llm_failed")
    if "LLM 跳过" in reason_text:
        signals.append("llm_skipped")
    if "新建文本文档" in relative_path or "未命名" in relative_path:
        signals.append("generic_filename")
    if len(relative_path.split("/")) <= 1:
        signals.append("missing_source_hierarchy")
    if not signals:
        signals.append("auto_ready")
    return signals


def optional_row_value(row, key: str):
    return row[key] if key in row.keys() else None


def duplicate_file_id_set(connection, scan_run_id: int) -> set[int]:
    rows = connection.execute(
        """
        SELECT dgm.file_id
        FROM duplicate_group_members dgm
        JOIN duplicate_groups dg ON dg.id = dgm.group_id
        WHERE dg.scan_run_id = ?
        """,
        (scan_run_id,),
    ).fetchall()
    return {
        int(row["file_id"])
        for row in rows
    }


def confidence_bucket(confidence: float) -> str:
    if confidence >= 0.9:
        return "0.90-1.00"
    if confidence >= 0.75:
        return "0.75-0.89"
    if confidence >= 0.6:
        return "0.60-0.74"
    return "0.00-0.59"


def ordered_counter_dict(counter: Counter, order: list[str]) -> dict[str, int]:
    return {
        key: counter.get(key, 0)
        for key in order
    }


def latest_llm_audit_metrics(
    connection,
    scan_run_id: int,
) -> dict[str, int]:
    row = connection.execute(
        """
        SELECT message
        FROM audit_logs
        WHERE command = 'generate-plan'
          AND message LIKE '%LLM%'
          AND CAST(json_extract(args_json, '$.scan_run_id') AS INTEGER) = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (scan_run_id,),
    ).fetchone()
    if row is None:
        return {
            "requests": 0,
            "cache_hits": 0,
            "failures": 0,
            "skipped": 0,
        }

    message = str(row["message"])
    return {
        "requests": extract_metric(message, "requests"),
        "cache_hits": extract_metric(message, "cache_hits"),
        "failures": extract_metric(message, "failures"),
        "skipped": extract_metric(message, "skipped"),
    }


def extract_metric(message: str, name: str) -> int:
    import re

    match = re.search(rf"{name}=(\d+)", message)
    return int(match.group(1)) if match else 0


def scalar_int(connection, sql: str, params: tuple) -> int:
    row = connection.execute(sql, params).fetchone()
    return int(row[0] or 0)


def write_csv(path: Path, fieldnames: list[str], rows) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({
                field: sanitize_csv_cell(row[field])
                for field in fieldnames
            })
    ensure_private_file(path)
