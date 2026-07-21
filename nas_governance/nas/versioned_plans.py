import getpass
import hashlib
import socket
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from nas_governance.nas.db import utc_now
from nas_governance.nas.security import (
    canonical_json,
    chained_digest,
    current_integrity_settings,
)


@dataclass(frozen=True)
class PlanSnapshot:
    plan_id: str
    plan_version: int
    scan_run_id: int
    item_count: int
    source_snapshot_sha256: str


def review_actor() -> str:
    return f"{getpass.getuser()}@{socket.gethostname()}"


def latest_plan(connection: sqlite3.Connection, scan_run_id: int) -> sqlite3.Row | None:
    return connection.execute(
        """
        SELECT *
        FROM governance_plans
        WHERE scan_run_id = ?
        ORDER BY plan_version DESC, id DESC
        LIMIT 1
        """,
        (scan_run_id,),
    ).fetchone()


def create_plan_snapshot(
    connection: sqlite3.Connection,
    *,
    scan_run_id: int,
    model_identity: str,
    prompt_version: str,
) -> PlanSnapshot:
    """Freeze the generated proposal inputs while leaving review fields versioned."""
    scan = connection.execute(
        """
        SELECT id, started_at, completed_at, workspace, raw_import_path,
               status, files_scanned, errors
        FROM scan_runs
        WHERE id = ?
        """,
        (scan_run_id,),
    ).fetchone()
    if scan is None:
        raise RuntimeError(f"扫描记录不存在: {scan_run_id}")

    rows = connection.execute(
        """
        SELECT
            f.id AS file_id,
            f.relative_path,
            f.size_bytes,
            f.mtime,
            mp.source_path,
            mp.target_path,
            mp.suggested_filename,
            mp.confidence,
            mp.needs_review,
            mp.reason,
            COALESCE(fh.hexdigest, '') AS source_sha256,
            COALESCE(fh.status, 'missing') AS hash_status
        FROM migration_proposals mp
        JOIN files f ON f.id = mp.file_id
        LEFT JOIN file_hashes fh
          ON fh.file_id = f.id
         AND fh.algorithm = 'sha256'
        WHERE f.scan_run_id = ?
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()

    snapshot_payload = {
        "scan": dict(scan),
        "items": [dict(row) for row in rows],
    }
    source_snapshot_sha256 = hashlib.sha256(
        canonical_json(snapshot_payload).encode("utf-8")
    ).hexdigest()
    previous = latest_plan(connection, scan_run_id)
    plan_version = int(previous["plan_version"]) + 1 if previous else 1
    plan_id = (
        f"scan-{scan_run_id}-v{plan_version:04d}-"
        f"{source_snapshot_sha256[:12]}"
    )
    quality = connection.execute(
        "SELECT passed FROM quality_gate_results WHERE scan_run_id = ?",
        (scan_run_id,),
    ).fetchone()
    quality_gate_passed = bool(quality and int(quality["passed"]))
    created_at = utc_now()

    try:
        connection.execute(
            """
            INSERT INTO governance_plans (
                plan_id,
                plan_version,
                scan_run_id,
                status,
                source_snapshot_sha256,
                model_identity,
                prompt_version,
                quality_gate_passed,
                created_at,
                supersedes_plan_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan_id,
                plan_version,
                scan_run_id,
                "active",
                source_snapshot_sha256,
                model_identity,
                prompt_version,
                1 if quality_gate_passed else 0,
                created_at,
                str(previous["plan_id"]) if previous else None,
            ),
        )
        connection.executemany(
            """
            INSERT INTO governance_plan_items (
                plan_id,
                file_id,
                relative_path,
                source_path,
                target_path,
                suggested_filename,
                source_sha256,
                status,
                confidence,
                needs_review,
                reason,
                row_version,
                created_at,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            [
                (
                    plan_id,
                    int(row["file_id"]),
                    str(row["relative_path"]),
                    str(row["source_path"]),
                    str(row["target_path"]),
                    str(row["suggested_filename"]),
                    str(row["source_sha256"]),
                    "pending",
                    float(row["confidence"]),
                    int(row["needs_review"]),
                    str(row["reason"]),
                    created_at,
                    created_at,
                )
                for row in rows
            ],
        )
        connection.commit()
    except BaseException:
        connection.rollback()
        raise

    return PlanSnapshot(
        plan_id=plan_id,
        plan_version=plan_version,
        scan_run_id=scan_run_id,
        item_count=len(rows),
        source_snapshot_sha256=source_snapshot_sha256,
    )


def validate_review_target(target_path: str, managed_library_dir: Path) -> str:
    root = managed_library_dir.expanduser()
    if root.is_symlink():
        raise PermissionError(f"正式库根目录不能是符号链接: {root}")
    root.mkdir(parents=True, exist_ok=True)
    root_resolved = root.resolve(strict=True)
    candidate = Path(target_path).expanduser()
    if not candidate.is_absolute():
        candidate = root_resolved / candidate
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise PermissionError(
            f"审核目标越过正式库边界: {target_path}"
        ) from exc
    if resolved == root_resolved:
        raise ValueError("审核目标不能是正式库目录本身")
    if len(str(resolved)) > 240:
        raise ValueError(f"审核目标路径过长: {resolved}")
    return str(resolved)


def review_plan_item(
    connection: sqlite3.Connection,
    *,
    plan_id: str,
    plan_item_id: int,
    expected_row_version: int,
    new_status: str,
    new_target_path: str,
    reviewer: str,
    comment: str,
) -> int:
    """Apply one optimistic review decision and append its hash-linked event."""
    if new_status not in {"pending", "approved", "rejected", "needs_review"}:
        raise ValueError(f"不支持的审核状态: {new_status}")
    reviewer = reviewer.strip()
    if not reviewer:
        raise ValueError("审核人不能为空")

    connection.execute("SAVEPOINT review_plan_item")
    try:
        item = connection.execute(
            """
            SELECT *
            FROM governance_plan_items
            WHERE id = ? AND plan_id = ?
            """,
            (plan_item_id, plan_id),
        ).fetchone()
        if item is None:
            raise ValueError(
                f"计划项不存在或不属于指定计划: {plan_item_id}"
            )
        current_version = int(item["row_version"])
        if current_version != expected_row_version:
            raise RuntimeError(
                "计划项已被其他审核更新："
                f"expected={expected_row_version}, actual={current_version}"
            )
        if new_status == "approved":
            collision = connection.execute(
                """
                SELECT id
                FROM governance_plan_items
                WHERE plan_id = ?
                  AND id != ?
                  AND status = 'approved'
                  AND target_path = ?
                LIMIT 1
                """,
                (plan_id, plan_item_id, new_target_path),
            ).fetchone()
            if collision is not None:
                raise ValueError(
                    "同一计划中存在已批准的重复目标路径："
                    f"plan_item_id={collision['id']}"
                )

        reviewed_at = utc_now()
        new_row_version = current_version + 1
        result = connection.execute(
            """
            UPDATE governance_plan_items
            SET target_path = ?,
                status = ?,
                needs_review = ?,
                reviewer = ?,
                review_comment = ?,
                reviewed_at = ?,
                row_version = ?,
                updated_at = ?
            WHERE id = ?
              AND plan_id = ?
              AND row_version = ?
            """,
            (
                new_target_path,
                new_status,
                1 if new_status == "needs_review" else 0,
                reviewer,
                comment,
                reviewed_at,
                new_row_version,
                reviewed_at,
                plan_item_id,
                plan_id,
                expected_row_version,
            ),
        )
        if result.rowcount != 1:
            raise RuntimeError("计划项版本冲突，审核未写入")

        previous = connection.execute(
            """
            SELECT event_hash
            FROM plan_review_events
            WHERE plan_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (plan_id,),
        ).fetchone()
        previous_hash = str(previous["event_hash"]) if previous else ""
        integrity_version, integrity_key, key_id = current_integrity_settings()
        payload = _review_event_payload(
            plan_id=plan_id,
            plan_item_id=plan_item_id,
            previous_status=str(item["status"]),
            new_status=new_status,
            previous_target_path=str(item["target_path"]),
            new_target_path=new_target_path,
            reviewer=reviewer,
            comment=comment,
            row_version=new_row_version,
            reviewed_at=reviewed_at,
        )
        if integrity_version >= 2:
            payload["integrity_version"] = integrity_version
            payload["key_id"] = key_id
        event_hash = chained_digest(
            payload,
            previous_hash,
            key=integrity_key,
            use_environment_key=False,
        )
        connection.execute(
            """
            INSERT INTO plan_review_events (
                plan_id,
                plan_item_id,
                previous_status,
                new_status,
                previous_target_path,
                new_target_path,
                reviewer,
                comment,
                row_version,
                reviewed_at,
                previous_event_hash,
                event_hash,
                integrity_version,
                key_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan_id,
                plan_item_id,
                str(item["status"]),
                new_status,
                str(item["target_path"]),
                new_target_path,
                reviewer,
                comment,
                new_row_version,
                reviewed_at,
                previous_hash,
                event_hash,
                integrity_version,
                key_id,
            ),
        )
        connection.execute(
            """
            UPDATE migration_proposals
            SET target_path = ?,
                suggested_filename = ?,
                status = ?,
                needs_review = ?
            WHERE file_id = ?
            """,
            (
                new_target_path,
                Path(new_target_path).name,
                new_status,
                1 if new_status == "needs_review" else 0,
                int(item["file_id"]),
            ),
        )
        connection.execute("RELEASE SAVEPOINT review_plan_item")
    except BaseException:
        connection.execute("ROLLBACK TO SAVEPOINT review_plan_item")
        connection.execute("RELEASE SAVEPOINT review_plan_item")
        raise
    return new_row_version


def verify_plan_review_chain(
    connection: sqlite3.Connection,
    plan_id: str | None = None,
) -> tuple[bool, list[int]]:
    """Verify event hashes and their materialized plan-item tails.

    Positive identifiers are invalid event ids. Negative identifiers denote a
    plan item whose current review state does not match its latest event.
    """
    params: tuple[str, ...] = (plan_id,) if plan_id else ()
    where = "WHERE plan_id = ?" if plan_id else ""
    rows = connection.execute(
        f"""
        SELECT *
        FROM plan_review_events
        {where}
        ORDER BY plan_id, id
        """,
        params,
    ).fetchall()
    invalid: list[int] = []
    expected_previous_by_plan: dict[str, str] = {}
    _current_version, current_key, current_key_id = current_integrity_settings()
    for row in rows:
        row_plan_id = str(row["plan_id"])
        expected_previous = expected_previous_by_plan.get(row_plan_id, "")
        payload = _review_event_payload(
            plan_id=row_plan_id,
            plan_item_id=int(row["plan_item_id"]),
            previous_status=str(row["previous_status"]),
            new_status=str(row["new_status"]),
            previous_target_path=str(row["previous_target_path"]),
            new_target_path=str(row["new_target_path"]),
            reviewer=str(row["reviewer"]),
            comment=str(row["comment"]),
            row_version=int(row["row_version"]),
            reviewed_at=str(row["reviewed_at"]),
        )
        integrity_version = int(row["integrity_version"])
        if integrity_version >= 2:
            payload["integrity_version"] = integrity_version
            payload["key_id"] = str(row["key_id"])
        expected_hash = chained_digest(
            payload,
            expected_previous,
            key=(current_key if integrity_version >= 2 else None),
            use_environment_key=False,
        )
        hash_matches = str(row["event_hash"]) == expected_hash
        if integrity_version == 1 and not hash_matches and current_key:
            legacy_hmac = chained_digest(
                payload,
                expected_previous,
                key=current_key,
                use_environment_key=False,
            )
            hash_matches = str(row["event_hash"]) == legacy_hmac
        key_matches = (
            integrity_version == 1
            or bool(current_key)
            and str(row["key_id"]) == current_key_id
        )
        if (
            str(row["previous_event_hash"]) != expected_previous
            or not hash_matches
            or not key_matches
        ):
            invalid.append(int(row["id"]))
        expected_previous_by_plan[row_plan_id] = str(row["event_hash"])
    item_params: tuple[str, ...] = (plan_id,) if plan_id else ()
    item_where = "AND gpi.plan_id = ?" if plan_id else ""
    materialized = connection.execute(
        f"""
        SELECT
            gpi.id AS plan_item_id,
            gpi.status,
            gpi.target_path,
            gpi.row_version,
            COALESCE(gpi.reviewer, '') AS reviewer,
            COALESCE(gpi.review_comment, '') AS review_comment,
            COALESCE(gpi.reviewed_at, '') AS reviewed_at,
            pre.id AS event_id,
            pre.new_status,
            pre.new_target_path,
            pre.row_version AS event_row_version,
            pre.reviewer AS event_reviewer,
            pre.comment AS event_comment,
            pre.reviewed_at AS event_reviewed_at
        FROM governance_plan_items gpi
        LEFT JOIN plan_review_events pre ON pre.id = (
            SELECT MAX(latest.id)
            FROM plan_review_events latest
            WHERE latest.plan_item_id = gpi.id
              AND latest.plan_id = gpi.plan_id
        )
        WHERE gpi.reviewed_at IS NOT NULL
          {item_where}
        ORDER BY gpi.id
        """,
        item_params,
    ).fetchall()
    for item in materialized:
        tail_matches = item["event_id"] is not None and (
            str(item["status"]) == str(item["new_status"])
            and str(item["target_path"]) == str(item["new_target_path"])
            and int(item["row_version"]) == int(item["event_row_version"])
            and str(item["reviewer"]) == str(item["event_reviewer"])
            and str(item["review_comment"]) == str(item["event_comment"])
            and str(item["reviewed_at"]) == str(item["event_reviewed_at"])
        )
        marker = -int(item["plan_item_id"])
        if not tail_matches and marker not in invalid:
            invalid.append(marker)
    return not invalid, invalid


def _review_event_payload(
    *,
    plan_id: str,
    plan_item_id: int,
    previous_status: str,
    new_status: str,
    previous_target_path: str,
    new_target_path: str,
    reviewer: str,
    comment: str,
    row_version: int,
    reviewed_at: str,
) -> dict[str, object]:
    return {
        "plan_id": plan_id,
        "plan_item_id": plan_item_id,
        "previous_status": previous_status,
        "new_status": new_status,
        "previous_target_path": previous_target_path,
        "new_target_path": new_target_path,
        "reviewer": reviewer,
        "comment": comment,
        "row_version": row_version,
        "reviewed_at": reviewed_at,
    }
