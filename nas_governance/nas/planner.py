import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from nas_governance.models.base import ModelAdapter
from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, fetch_files, latest_scan_run_id, log_audit, utc_now
from nas_governance.nas.llm_planner import (
    PROMPT_VERSION,
    LlmClassification,
    LlmContextItem,
    build_llm_context,
    classification_from_payload,
    classify_batch_with_llm,
    llm_cache_key,
    llm_classification_to_json,
    model_identity,
)
from nas_governance.nas.locking import workspace_locked
from nas_governance.nas.quality import QualityGateResult, evaluate_quality_gate
from nas_governance.nas.search import rebuild_search_index
from nas_governance.nas.versioned_plans import create_plan_snapshot, review_actor

DOC_TYPE_KEYWORDS = (
    ("合同", "contracts"),
    ("协议", "contracts"),
    ("报价", "finance"),
    ("发票", "finance"),
    ("预算", "finance"),
    ("财务", "finance"),
    ("会议", "meetings"),
    ("纪要", "meetings"),
    ("方案", "plans"),
    ("计划", "plans"),
    ("需求", "requirements"),
    ("设计", "design"),
    ("报告", "reports"),
    ("总结", "reports"),
)

RULES_PLAN_VERSION = "nas-rules-classification-v2"


@dataclass(frozen=True)
class PlanSummary:
    scan_run_id: int
    proposals: int
    needs_review: int
    quality_gate: QualityGateResult
    plan_id: str = ""
    plan_version: int = 0
    llm_requests: int = 0
    llm_cache_hits: int = 0
    llm_failures: int = 0
    llm_skipped: int = 0


@workspace_locked("generate-plan")
def generate_migration_plan(
    config: NasConfig,
    scan_run_id: int | None = None,
    model: ModelAdapter | None = None,
    llm_batch_size: int = 8,
    llm_max_files: int | None = None,
    use_llm_cache: bool = True,
    allow_external_llm: bool = False,
    allow_restricted_llm: bool = False,
) -> PlanSummary:
    validate_external_llm_authorization(
        model=model,
        allow_external_llm=allow_external_llm,
        allow_restricted_llm=allow_restricted_llm,
    )
    config.ensure_output_dirs()
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        files = fetch_files(connection, resolved_scan_run_id)
        quality_gate = evaluate_quality_gate(
            connection,
            config,
            resolved_scan_run_id,
        )
        log_audit(
            connection=connection,
            command="quality-gate",
            args={"scan_run_id": resolved_scan_run_id},
            status="success" if quality_gate.passed else "blocked",
            processed_count=len(quality_gate.checks),
            failed_count=len(quality_gate.failure_messages),
            message=(
                "治理质量门禁通过。"
                if quality_gate.passed
                else "治理质量门禁未通过，禁止 apply。"
            ),
        )
        file_duplicate_types = duplicate_types_by_file(connection, resolved_scan_run_id)
        text_extracts = text_extracts_by_file(connection, resolved_scan_run_id)
        llm_consent_event_id = (
            record_llm_consent(
                connection,
                scan_run_id=resolved_scan_run_id,
                model=model,
                allow_restricted_llm=allow_restricted_llm,
            )
            if model is not None
            else None
        )
        llm_results = resolve_llm_classifications(
            connection=connection,
            files=files,
            text_extracts=text_extracts,
            file_duplicate_types=file_duplicate_types,
            model=model,
            batch_size=llm_batch_size,
            max_files=llm_max_files,
            use_cache=use_llm_cache,
            allow_restricted=allow_restricted_llm,
        )
        proposals = 0
        needs_review = 0

        for file_row in files:
            duplicate_type = file_duplicate_types.get(int(file_row["id"]))
            classification = classify_file_with_optional_llm(
                file_row=file_row,
                llm_result=llm_results.classifications.get(int(file_row["id"])),
                llm_error=llm_results.errors.get(int(file_row["id"])),
                llm_skipped=llm_results.skipped.get(int(file_row["id"])),
                text_extract=text_extracts.get(int(file_row["id"])),
            )
            confidence = float(classification["confidence"])
            review = (
                bool(classification.get("needs_review", False))
                or bool(classification.get("llm_error"))
                or confidence < 0.65
                or int(file_row["is_parseable"]) == 0
                or duplicate_type is not None
            )
            if review:
                needs_review += 1

            suggested_filename = build_suggested_filename(file_row, classification)
            owner = str(classification["owner"])
            doc_type = str(classification["doc_type"])
            year = str(classification["year"])
            target_path = (
                config.managed_library_dir
                / owner
                / doc_type
                / year
                / suggested_filename
            )

            connection.execute(
                """
                INSERT INTO classification_suggestions (
                    file_id,
                    suggested_owner,
                    suggested_doc_type,
                    suggested_year,
                    suggested_topic,
                    confidence,
                    reason,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    suggested_owner = excluded.suggested_owner,
                    suggested_doc_type = excluded.suggested_doc_type,
                    suggested_year = excluded.suggested_year,
                    suggested_topic = excluded.suggested_topic,
                    confidence = excluded.confidence,
                    reason = excluded.reason,
                    created_at = excluded.created_at
                """,
                (
                    int(file_row["id"]),
                    classification["owner"],
                    classification["doc_type"],
                    classification["year"],
                    classification["topic"],
                    confidence,
                    classification["reason"],
                    utc_now(),
                ),
            )
            connection.execute(
                """
                INSERT INTO migration_proposals (
                    file_id,
                    source_path,
                    target_path,
                    suggested_filename,
                    status,
                    confidence,
                    reason,
                    needs_review,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    source_path = excluded.source_path,
                    target_path = excluded.target_path,
                    suggested_filename = excluded.suggested_filename,
                    status = excluded.status,
                    confidence = excluded.confidence,
                    reason = excluded.reason,
                    needs_review = excluded.needs_review,
                    created_at = excluded.created_at
                """,
                (
                    int(file_row["id"]),
                    str(config.raw_import_path / str(file_row["relative_path"])),
                    str(target_path),
                    suggested_filename,
                    "pending",
                    confidence,
                    classification["reason"],
                    1 if review else 0,
                    utc_now(),
                ),
            )
            proposals += 1

        connection.commit()
        rebuild_search_index(connection, resolved_scan_run_id)
        snapshot = create_plan_snapshot(
            connection,
            scan_run_id=resolved_scan_run_id,
            model_identity=(
                model_identity(model)
                if model is not None
                else "rules-only"
            ),
            prompt_version=(
                PROMPT_VERSION
                if model is not None
                else RULES_PLAN_VERSION
            ),
        )
        log_audit(
            connection=connection,
            command="generate-plan",
            args={
                "workspace": str(config.workspace),
                "scan_run_id": resolved_scan_run_id,
                "llm_enabled": model is not None,
                "llm_batch_size": llm_batch_size,
                "llm_max_files": llm_max_files,
                "use_llm_cache": use_llm_cache,
                "allow_external_llm": allow_external_llm,
                "allow_restricted_llm": allow_restricted_llm,
                "llm_consent_event_id": llm_consent_event_id,
                "plan_id": snapshot.plan_id,
                "plan_version": snapshot.plan_version,
                "quality_gate_passed": quality_gate.passed,
            },
            status="success",
            processed_count=proposals,
            failed_count=llm_results.failures,
            message="完成 dry-run 迁移和命名计划生成。"
            + (
                f" 已启用 LLM 增强，requests={llm_results.requests}, "
                f"cache_hits={llm_results.cache_hits}, "
                f"failures={llm_results.failures}, skipped={llm_results.skipped_count}。"
                if model is not None
                else ""
            ),
        )

    return PlanSummary(
        scan_run_id=resolved_scan_run_id,
        proposals=proposals,
        needs_review=needs_review,
        quality_gate=quality_gate,
        plan_id=snapshot.plan_id,
        plan_version=snapshot.plan_version,
        llm_requests=llm_results.requests,
        llm_cache_hits=llm_results.cache_hits,
        llm_failures=llm_results.failures,
        llm_skipped=llm_results.skipped_count,
    )


def validate_external_llm_authorization(
    *,
    model: ModelAdapter | None,
    allow_external_llm: bool,
    allow_restricted_llm: bool,
) -> None:
    if model is not None and not allow_external_llm:
        raise PermissionError(
            "调用外部 LLM 必须在核心 API 显式设置 allow_external_llm=True。"
        )
    if allow_restricted_llm and (model is None or not allow_external_llm):
        raise PermissionError(
            "allow_restricted_llm 需要外部模型及 allow_external_llm=True。"
        )


def record_llm_consent(
    connection,
    *,
    scan_run_id: int,
    model: ModelAdapter,
    allow_restricted_llm: bool,
) -> int:
    eligible = connection.execute(
        """
        SELECT COUNT(*)
        FROM files f
        LEFT JOIN document_security ds ON ds.file_id = f.id
        WHERE f.scan_run_id = ?
          AND (
              ?
              OR COALESCE(ds.sensitivity_level, 'internal') != 'restricted'
          )
        """,
        (scan_run_id, 1 if allow_restricted_llm else 0),
    ).fetchone()
    cursor = connection.execute(
        """
        INSERT INTO llm_consent_events (
            scan_run_id,
            created_at,
            actor,
            model_identity,
            prompt_version,
            allow_restricted,
            eligible_file_count,
            redacted_metadata_only
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
        """,
        (
            scan_run_id,
            utc_now(),
            review_actor(),
            model_identity(model),
            PROMPT_VERSION,
            1 if allow_restricted_llm else 0,
            int(eligible[0]) if eligible else 0,
        ),
    )
    if cursor.lastrowid is None:
        raise RuntimeError("记录外部 LLM 授权事件失败")
    connection.commit()
    return int(cursor.lastrowid)


@dataclass(frozen=True)
class LlmResolution:
    classifications: dict[int, LlmClassification]
    errors: dict[int, str]
    skipped: dict[int, str]
    requests: int = 0
    cache_hits: int = 0

    @property
    def failures(self) -> int:
        return len(self.errors)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped)


def resolve_llm_classifications(
    connection,
    files,
    text_extracts: dict[int, dict[str, Any]],
    file_duplicate_types: dict[int, str],
    model: ModelAdapter | None,
    batch_size: int,
    max_files: int | None,
    use_cache: bool,
    allow_restricted: bool = False,
) -> LlmResolution:
    if model is None:
        return LlmResolution(
            classifications={},
            errors={},
            skipped={},
        )

    resolved_model_identity = model_identity(model)
    classifications: dict[int, LlmClassification] = {}
    errors: dict[int, str] = {}
    skipped: dict[int, str] = {}
    pending: list[tuple[int, dict[str, Any], str]] = []
    cache_hits = 0
    llm_budget_used = 0

    for file_row in files:
        file_id = int(file_row["id"])
        context = build_llm_context(
            file_row=file_row,
            text_extract=text_extracts.get(file_id),
            duplicate_type=file_duplicate_types.get(file_id),
        )
        cache_key = llm_cache_key(resolved_model_identity, context)

        if (
            context.get("sensitivity_level") == "restricted"
            and not allow_restricted
        ):
            skipped[file_id] = "高敏文档默认禁止外发到 LLM。"
            continue

        if use_cache:
            cached = read_cached_classification(connection, cache_key)
            if cached is not None:
                classifications[file_id] = cached
                cache_hits += 1
                continue

        if max_files is not None and llm_budget_used >= max_files:
            skipped[file_id] = f"已达到 LLM 文件上限: {max_files}"
            continue

        pending.append((file_id, context, cache_key))
        llm_budget_used += 1

    requests = 0
    safe_batch_size = max(1, batch_size)
    for index in range(0, len(pending), safe_batch_size):
        chunk = pending[index : index + safe_batch_size]
        items = [
            LlmContextItem(
                item_id=file_id,
                context=context,
            )
            for file_id, context, _cache_key in chunk
        ]
        requests += 1
        try:
            chunk_results = classify_batch_with_llm(model, items)
        except Exception as exc:
            for file_id, context, cache_key in chunk:
                message = str(exc)
                errors[file_id] = message
                write_cached_classification(
                    connection=connection,
                    cache_key=cache_key,
                    resolved_model_identity=resolved_model_identity,
                    context=context,
                    classification=None,
                    error=message,
                )
            continue

        for file_id, context, cache_key in chunk:
            classification = chunk_results.get(file_id)
            if classification is None:
                message = "模型批量输出缺少该文件的分类结果。"
                errors[file_id] = message
                write_cached_classification(
                    connection=connection,
                    cache_key=cache_key,
                    resolved_model_identity=resolved_model_identity,
                    context=context,
                    classification=None,
                    error=message,
                )
                continue

            classifications[file_id] = classification
            write_cached_classification(
                connection=connection,
                cache_key=cache_key,
                resolved_model_identity=resolved_model_identity,
                context=context,
                classification=classification,
                error=None,
            )

    connection.commit()
    return LlmResolution(
        classifications=classifications,
        errors=errors,
        skipped=skipped,
        requests=requests,
        cache_hits=cache_hits,
    )


def read_cached_classification(connection, cache_key: str) -> LlmClassification | None:
    row = connection.execute(
        """
        SELECT result_json, status
        FROM llm_classification_cache
        WHERE cache_key = ?
        """,
        (cache_key,),
    ).fetchone()
    if row is None or row["status"] != "success" or not row["result_json"]:
        return None

    payload = json_loads_dict(str(row["result_json"]))
    return classification_from_payload(payload)


def write_cached_classification(
    connection,
    cache_key: str,
    resolved_model_identity: str,
    context: dict[str, Any],
    classification: LlmClassification | None,
    error: str | None,
) -> None:
    status = "success" if classification is not None else "error"
    result_json = (
        llm_classification_to_json(classification)
        if classification is not None
        else None
    )
    connection.execute(
        """
        INSERT INTO llm_classification_cache (
            cache_key,
            model_identity,
            prompt_version,
            context_json,
            result_json,
            status,
            error,
            created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cache_key) DO UPDATE SET
            result_json = excluded.result_json,
            status = excluded.status,
            error = excluded.error,
            created_at = excluded.created_at
        """,
        (
            cache_key,
            resolved_model_identity,
            PROMPT_VERSION,
            json_dumps(context),
            result_json,
            status,
            error,
            utc_now(),
        ),
    )


def json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def json_loads_dict(value: str) -> dict[str, Any]:
    import json

    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise ValueError("缓存中的 LLM 分类结果不是 JSON 对象。")
    return parsed


def classify_file_with_optional_llm(
    file_row,
    llm_result: LlmClassification | None,
    llm_error: str | None,
    llm_skipped: str | None,
    text_extract: dict[str, Any] | None = None,
) -> dict[str, str | float | bool]:
    fallback = classify_file(file_row, text_extract=text_extract)
    if llm_result is not None:
        return llm_classification_to_dict(llm_result)

    if llm_error:
        fallback["needs_review"] = False
        fallback["llm_error"] = llm_error
        fallback["needs_review"] = True
        fallback["reason"] = f"{fallback['reason']} LLM 失败，已回退规则: {llm_error}"
        return fallback

    if llm_skipped:
        fallback["needs_review"] = True
        fallback["llm_error"] = llm_skipped
        fallback["reason"] = f"{fallback['reason']} LLM 跳过，已回退规则: {llm_skipped}"
        return fallback

    fallback["needs_review"] = False
    return fallback


def llm_classification_to_dict(
    classification: LlmClassification,
) -> dict[str, str | float | bool]:
    return {
        "owner": classification.owner,
        "doc_type": classification.doc_type,
        "year": classification.year,
        "document_date": classification.document_date or "",
        "topic": classification.topic,
        "confidence": classification.confidence,
        "needs_review": classification.needs_review,
        "reason": f"LLM: {classification.reason}",
    }


def classify_file(
    file_row,
    text_extract: dict[str, Any] | None = None,
) -> dict[str, str | float]:
    relative_path = str(file_row["relative_path"])
    path_parts = relative_path.split("/")
    stem = str(file_row["stem"])
    summary = str((text_extract or {}).get("summary", ""))
    keywords = str((text_extract or {}).get("keywords", ""))
    path_text = f"{relative_path} {stem}".lower()
    content_text = f"{summary} {keywords}".lower()

    owner = infer_owner(path_parts)
    doc_type = "general"
    reason_parts = []
    confidence = 0.45

    for keyword, candidate in DOC_TYPE_KEYWORDS:
        if keyword in path_text:
            doc_type = candidate
            confidence += 0.2
            reason_parts.append(f"命中文档类型关键词: {keyword}")
            break
        if keyword in content_text:
            doc_type = candidate
            confidence += 0.18
            reason_parts.append(f"摘要或关键词命中文档类型: {keyword}")
            break

    if owner != "unassigned":
        confidence += 0.1
        reason_parts.append("使用原始路径第一层作为归属候选。")

    topic = sanitize_component(extract_topic(stem))
    if is_generic_topic(topic) and keywords:
        topic = sanitize_component("-".join(keywords.split(", ")[:3]))
        reason_parts.append("通用文件名已用内容关键词补充主题。")

    date_source = f"{relative_path} {summary[:200]}"
    year = extract_year(date_source) or datetime.fromtimestamp(
        float(file_row["mtime"]),
        tz=timezone.utc,
    ).strftime("%Y")

    if topic != "untitled":
        confidence += 0.1

    return {
        "owner": owner,
        "doc_type": doc_type,
        "year": year,
        "document_date": extract_document_date(date_source),
        "topic": topic,
        "version": extract_version(stem),
        "confidence": min(confidence, 0.85),
        "reason": " ".join(reason_parts) or "基于路径、文件名和修改时间生成初始建议。",
    }


def build_suggested_filename(file_row, classification: dict[str, str | float]) -> str:
    date = str(classification.get("document_date") or "") or datetime.fromtimestamp(
        float(file_row["mtime"]),
        tz=timezone.utc,
    ).strftime("%Y-%m-%d")
    owner = str(classification["owner"])
    doc_type = str(classification["doc_type"])
    topic = str(classification["topic"])
    version = str(classification.get("version") or "v1")
    suffix = str(file_row["suffix"])
    return f"{date}__{owner}__{doc_type}__{topic}__{version}{suffix}"


def extract_topic(stem: str) -> str:
    text = re.sub(r"[\s_]+", "-", stem.strip())
    text = re.sub(r"(?i)(copy|副本|复件|最终版|最新版)", "", text)
    text = re.sub(r"[-.]{2,}", "-", text).strip("-. ")
    return text[:60] or "untitled"


def infer_owner(path_parts: list[str]) -> str:
    generic_parts = {
        "desktop",
        "documents",
        "downloads",
        "upload",
        "uploads",
        "新建文件夹",
        "原始资料",
        "原文件",
    }
    for part in path_parts[:-1]:
        candidate = sanitize_component(part)
        if candidate.lower() not in generic_parts:
            return candidate
    return "unassigned"


def is_generic_topic(topic: str) -> bool:
    lowered = topic.lower()
    return any(
        marker in lowered
        for marker in ("untitled", "未命名", "新建文本文档", "document", "file")
    )


def extract_version(stem: str) -> str:
    match = re.search(r"(?i)(?:^|[\s_.-])(v\d+(?:\.\d+)*)(?:$|[\s_.-])", stem)
    if match:
        return match.group(1).lower()
    chinese = re.search(r"第\s*(\d+)\s*版", stem)
    if chinese:
        return f"v{chinese.group(1)}"
    return "v1"


def extract_year(text: str) -> str | None:
    match = re.search(r"(20\d{2}|19\d{2})", text)
    return match.group(1) if match else None


def extract_document_date(text: str) -> str:
    match = re.search(r"(20\d{2}|19\d{2})[-_.年](\d{1,2})[-_.月](\d{1,2})", text)
    if not match:
        return ""
    year, month, day = match.groups()
    return f"{year}-{int(month):02d}-{int(day):02d}"


def sanitize_component(value: str) -> str:
    value = value.strip()
    value = re.sub(r"[\\/:*?\"<>|]+", "-", value)
    value = re.sub(r"\s+", "-", value)
    value = value.strip(".- ")
    return value[:80] or "unassigned"


def duplicate_types_by_file(connection, scan_run_id: int) -> dict[int, str]:
    rows = connection.execute(
        """
        SELECT dgm.file_id, dg.group_type
        FROM duplicate_group_members dgm
        JOIN duplicate_groups dg ON dg.id = dgm.group_id
        WHERE dg.scan_run_id = ?
        """,
        (scan_run_id,),
    ).fetchall()
    return {
        int(row["file_id"]): str(row["group_type"])
        for row in rows
    }


def text_extracts_by_file(connection, scan_run_id: int) -> dict[int, dict[str, Any]]:
    rows = connection.execute(
        """
        SELECT
            te.file_id,
            te.summary,
            te.keywords,
            te.char_count,
            te.status
        FROM text_extracts te
        JOIN files f ON f.id = te.file_id
        WHERE f.scan_run_id = ?
        """,
        (scan_run_id,),
    ).fetchall()
    return {
        int(row["file_id"]): {
            "summary": str(row["summary"]),
            "keywords": str(row["keywords"]),
            "char_count": int(row["char_count"]),
            "status": str(row["status"]),
        }
        for row in rows
    }
