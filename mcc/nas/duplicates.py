import re
from dataclasses import dataclass

from mcc.nas.config import NasConfig
from mcc.nas.db import connect, latest_scan_run_id, log_audit, utc_now


@dataclass(frozen=True)
class DuplicateSummary:
    scan_run_id: int
    exact_groups: int
    suspected_groups: int


def detect_duplicates(
    config: NasConfig,
    scan_run_id: int | None = None,
) -> DuplicateSummary:
    config.ensure_output_dirs()
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        connection.execute(
            "DELETE FROM duplicate_groups WHERE scan_run_id = ?",
            (resolved_scan_run_id,),
        )
        exact_groups = insert_exact_duplicate_groups(
            connection,
            resolved_scan_run_id,
        )
        suspected_groups = insert_suspected_duplicate_groups(
            connection,
            resolved_scan_run_id,
        )
        connection.commit()
        log_audit(
            connection=connection,
            command="detect-duplicates",
            args={
                "workspace": str(config.workspace),
                "scan_run_id": resolved_scan_run_id,
            },
            status="success",
            processed_count=exact_groups + suspected_groups,
            failed_count=0,
            message="完成重复和疑似重复文件检测。",
        )

    return DuplicateSummary(
        scan_run_id=resolved_scan_run_id,
        exact_groups=exact_groups,
        suspected_groups=suspected_groups,
    )


def insert_exact_duplicate_groups(connection, scan_run_id: int) -> int:
    rows = connection.execute(
        """
        SELECT fh.hexdigest, GROUP_CONCAT(f.id) AS file_ids, COUNT(*) AS count
        FROM file_hashes fh
        JOIN files f ON f.id = fh.file_id
        WHERE f.scan_run_id = ?
          AND fh.algorithm = 'sha256'
          AND fh.status = 'success'
          AND fh.hexdigest IS NOT NULL
        GROUP BY fh.hexdigest
        HAVING COUNT(*) > 1
        """,
        (scan_run_id,),
    ).fetchall()

    created = 0
    for row in rows:
        group_id = create_duplicate_group(
            connection=connection,
            scan_run_id=scan_run_id,
            group_type="exact",
            group_key=str(row["hexdigest"]),
            confidence=1.0,
            reason="SHA-256 完全一致。",
        )
        insert_members(
            connection,
            group_id,
            [int(value) for value in str(row["file_ids"]).split(",")],
        )
        created += 1

    return created


def insert_suspected_duplicate_groups(connection, scan_run_id: int) -> int:
    rows = connection.execute(
        """
        SELECT
            f.id,
            f.stem,
            f.size_bytes,
            f.relative_path,
            COALESCE(te.summary, '') AS summary
        FROM files f
        LEFT JOIN text_extracts te ON te.file_id = f.id
        WHERE f.scan_run_id = ?
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()

    grouped: dict[str, list[int]] = {}
    for row in rows:
        key = suspected_key(
            stem=str(row["stem"]),
            size_bytes=int(row["size_bytes"]),
            summary=str(row["summary"]),
        )
        grouped.setdefault(key, []).append(int(row["id"]))

    created = 0
    for key, file_ids in sorted(grouped.items()):
        if len(file_ids) < 2:
            continue
        group_id = create_duplicate_group(
            connection=connection,
            scan_run_id=scan_run_id,
            group_type="suspected",
            group_key=key,
            confidence=0.72,
            reason="归一化文件名、大小区间或文本摘要相近。",
        )
        insert_members(connection, group_id, file_ids)
        created += 1

    return created


def create_duplicate_group(
    connection,
    scan_run_id: int,
    group_type: str,
    group_key: str,
    confidence: float,
    reason: str,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO duplicate_groups (
            scan_run_id,
            group_type,
            group_key,
            confidence,
            reason,
            created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            scan_run_id,
            group_type,
            group_key,
            confidence,
            reason,
            utc_now(),
        ),
    )
    return int(cursor.lastrowid)


def insert_members(connection, group_id: int, file_ids: list[int]) -> None:
    for index, file_id in enumerate(sorted(file_ids)):
        connection.execute(
            """
            INSERT OR IGNORE INTO duplicate_group_members (
                group_id,
                file_id,
                role
            ) VALUES (?, ?, ?)
            """,
            (
                group_id,
                file_id,
                "canonical_candidate" if index == 0 else "duplicate_candidate",
            ),
        )


def suspected_key(stem: str, size_bytes: int, summary: str) -> str:
    normalized_stem = normalize_stem(stem)
    size_bucket = max(1, round(size_bytes / 4096))
    summary_key = normalize_summary(summary)
    if summary_key:
        return f"text:{summary_key}"
    return f"name-size:{normalized_stem}:{size_bucket}"


def normalize_stem(stem: str) -> str:
    text = stem.lower()
    text = re.sub(r"[\s._-]+", "", text)
    text = re.sub(r"(copy|副本|复件|最终版|最新版|v\d+|\d{4}[-_年]?\d{0,2})", "", text)
    return text or stem.lower()


def normalize_summary(summary: str) -> str:
    text = re.sub(r"\s+", "", summary.lower())
    if len(text) < 80:
        return ""
    return text[:120]

