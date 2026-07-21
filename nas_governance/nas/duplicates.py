import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from hashlib import sha256

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, latest_scan_run_id, log_audit, utc_now
from nas_governance.nas.locking import workspace_locked


@dataclass(frozen=True)
class DuplicateSummary:
    scan_run_id: int
    exact_groups: int
    suspected_groups: int


@workspace_locked("detect-duplicates")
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
        file_ids = [
            int(value)
            for value in str(row["file_ids"]).split(",")
        ]
        insert_members(
            connection,
            group_id,
            rank_canonical_candidates(connection, file_ids),
        )
        created += 1

    return created


def insert_suspected_duplicate_groups(connection, scan_run_id: int) -> int:
    rows = connection.execute(
        """
        SELECT
            f.id,
            f.stem,
            f.suffix,
            f.size_bytes,
            f.relative_path,
            f.is_parseable,
            f.parser_status,
            f.mtime,
            COALESCE(te.summary, '') AS summary,
            COALESCE(te.keywords, '') AS keywords,
            fh.hexdigest AS sha256
        FROM files f
        LEFT JOIN text_extracts te ON te.file_id = f.id
        LEFT JOIN file_hashes fh ON fh.file_id = f.id
            AND fh.algorithm = 'sha256'
            AND fh.status = 'success'
        WHERE f.scan_run_id = ?
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()

    row_by_id = {int(row["id"]): row for row in rows}
    candidate_buckets: dict[str, list[int]] = {}
    for row in rows:
        for key in suspected_candidate_keys(row):
            candidate_buckets.setdefault(key, []).append(int(row["id"]))

    parent = {file_id: file_id for file_id in row_by_id}
    evidence: dict[tuple[int, int], tuple[float, str]] = {}
    compared: set[tuple[int, int]] = set()

    for file_ids in candidate_buckets.values():
        unique_ids = sorted(set(file_ids))
        # Very broad buckets are templates, not useful candidate blocks.
        if len(unique_ids) > 200:
            continue
        for index, left_id in enumerate(unique_ids):
            for right_id in unique_ids[index + 1 :]:
                pair = (left_id, right_id)
                if pair in compared:
                    continue
                compared.add(pair)
                result = suspected_similarity(
                    row_by_id[left_id],
                    row_by_id[right_id],
                )
                if result is None:
                    continue
                confidence, reason = result
                union(parent, left_id, right_id)
                evidence[pair] = (confidence, reason)

    components: dict[int, list[int]] = {}
    for file_id in sorted(parent):
        root = find(parent, file_id)
        components.setdefault(root, []).append(file_id)

    created = 0
    for file_ids in sorted(components.values(), key=lambda values: values[0]):
        if len(file_ids) < 2:
            continue
        group_evidence = [
            value
            for pair, value in evidence.items()
            if pair[0] in file_ids and pair[1] in file_ids
        ]
        confidence = min(
            0.95,
            sum(item[0] for item in group_evidence) / len(group_evidence),
        )
        reasons = sorted({item[1] for item in group_evidence})
        group_key = sha256(
            ",".join(str(file_id) for file_id in file_ids).encode("utf-8")
        ).hexdigest()
        group_id = create_duplicate_group(
            connection=connection,
            scan_run_id=scan_run_id,
            group_type="suspected",
            group_key=group_key,
            confidence=confidence,
            reason="; ".join(reasons)[:240],
        )
        insert_members(
            connection,
            group_id,
            rank_canonical_candidates(connection, file_ids),
        )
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
    for index, file_id in enumerate(file_ids):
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


def suspected_candidate_keys(row) -> set[str]:
    stem = normalize_stem(str(row["stem"]))
    suffix = str(row["suffix"]).lower()
    size_bytes = int(row["size_bytes"])
    tokens = text_tokens(f"{row['summary']} {row['keywords']}")
    keys = {
        f"name:{suffix}:{stem[:24]}",
        f"size:{suffix}:{max(1, round(size_bytes / 16384))}",
    }
    for token in sorted(tokens)[:8]:
        keys.add(f"token:{suffix}:{token}")
    return keys


def suspected_similarity(left, right) -> tuple[float, str] | None:
    left_hash = str(left["sha256"] or "")
    right_hash = str(right["sha256"] or "")
    if left_hash and left_hash == right_hash:
        return None

    left_name = normalize_stem(str(left["stem"]))
    right_name = normalize_stem(str(right["stem"]))
    name_score = SequenceMatcher(None, left_name, right_name).ratio()
    left_size = int(left["size_bytes"])
    right_size = int(right["size_bytes"])
    size_score = (
        min(left_size, right_size) / max(left_size, right_size)
        if max(left_size, right_size)
        else 1.0
    )
    left_tokens = text_tokens(f"{left['summary']} {left['keywords']}")
    right_tokens = text_tokens(f"{right['summary']} {right['keywords']}")
    content_score = jaccard(left_tokens, right_tokens)

    if content_score >= 0.82 and size_score >= 0.65:
        confidence = 0.65 + 0.25 * content_score + 0.1 * size_score
        return min(confidence, 0.95), (
            f"内容词集相似度 {content_score:.2f}，"
            f"大小相似度 {size_score:.2f}"
        )
    if name_score >= 0.9 and size_score >= 0.85:
        confidence = 0.62 + 0.23 * name_score + 0.1 * size_score
        return min(confidence, 0.92), (
            f"文件名相似度 {name_score:.2f}，"
            f"大小相似度 {size_score:.2f}"
        )
    return None


def text_tokens(value: str) -> set[str]:
    normalized = re.sub(r"\s+", " ", value.lower())
    tokens = {
        token
        for token in re.findall(r"[a-z][a-z0-9_-]+", normalized)
        if len(token) >= 2
    }
    for run in re.findall(r"[\u4e00-\u9fff]+", normalized):
        if len(run) == 1:
            tokens.add(run)
            continue
        tokens.update(
            run[index : index + 2]
            for index in range(len(run) - 1)
        )
    return tokens


def jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def find(parent: dict[int, int], item: int) -> int:
    while parent[item] != item:
        parent[item] = parent[parent[item]]
        item = parent[item]
    return item


def union(parent: dict[int, int], left: int, right: int) -> None:
    left_root = find(parent, left)
    right_root = find(parent, right)
    if left_root != right_root:
        parent[max(left_root, right_root)] = min(left_root, right_root)


def rank_canonical_candidates(connection, file_ids: list[int]) -> list[int]:
    placeholders = ",".join("?" for _ in file_ids)
    rows = connection.execute(
        f"""
        SELECT id, relative_path, is_parseable, parser_status, mtime
        FROM files
        WHERE id IN ({placeholders})
        """,
        file_ids,
    ).fetchall()

    def rank(row) -> tuple[int, int, int, float, str]:
        path = str(row["relative_path"])
        generic = int(any(
            marker in path.lower()
            for marker in ("copy", "副本", "复件", "最终版", "最新版")
        ))
        return (
            -int(row["is_parseable"]),
            0 if str(row["parser_status"]) in {"success", "pending"} else 1,
            generic,
            -float(row["mtime"]),
            path,
        )

    return [int(row["id"]) for row in sorted(rows, key=rank)]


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
