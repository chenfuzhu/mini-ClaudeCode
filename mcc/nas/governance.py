import csv
import json
import shutil
from dataclasses import dataclass
from pathlib import Path

from mcc.nas.config import NasConfig
from mcc.nas.db import connect, latest_scan_run_id, log_audit, utc_now
from mcc.nas.fingerprint import sha256_file


VALID_STATUSES = {"pending", "approved", "rejected", "needs_review"}
MAX_TARGET_PATH_LENGTH = 240


@dataclass(frozen=True)
class ApprovalSummary:
    scan_run_id: int
    updated: int
    skipped: int


@dataclass(frozen=True)
class ExecutionSummary:
    execution_id: int
    mode: str
    processed: int
    failed: int
    report_path: Path
    backup_manifest_path: Path


@dataclass(frozen=True)
class RollbackSummary:
    execution_id: int
    rollback_plan_path: Path
    items: int


def approve_plan_from_csv(
    config: NasConfig,
    plan_csv: str | Path,
    scan_run_id: int | None = None,
) -> ApprovalSummary:
    path = config.resolve_inside_workspace(plan_csv)
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        updated = 0
        skipped = 0

        with path.open("r", encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            for row in reader:
                relative_path = (row.get("relative_path") or "").strip()
                status = (row.get("status") or "").strip()
                if not relative_path or status not in VALID_STATUSES:
                    skipped += 1
                    continue

                result = connection.execute(
                    """
                    UPDATE migration_proposals
                    SET status = ?,
                        needs_review = ?
                    WHERE file_id IN (
                        SELECT id FROM files
                        WHERE scan_run_id = ?
                          AND relative_path = ?
                    )
                    """,
                    (
                        status,
                        1 if status == "needs_review" else 0,
                        resolved_scan_run_id,
                        relative_path,
                    ),
                )
                if result.rowcount:
                    updated += result.rowcount
                else:
                    skipped += 1

        connection.commit()
        log_audit(
            connection=connection,
            command="approve-plan",
            args={
                "workspace": str(config.workspace),
                "plan_csv": str(path),
                "scan_run_id": resolved_scan_run_id,
            },
            status="success",
            processed_count=updated,
            failed_count=skipped,
            message="完成人工审核计划导入。",
        )

    return ApprovalSummary(
        scan_run_id=resolved_scan_run_id,
        updated=updated,
        skipped=skipped,
    )


def execute_plan(
    config: NasConfig,
    apply: bool = False,
    scan_run_id: int | None = None,
) -> ExecutionSummary:
    config.ensure_workspace_dirs()
    mode = "apply" if apply else "dry-run"
    report_path = config.reviewed_plan_dir / f"execution_{mode}.csv"
    backup_manifest_path = config.reviewed_plan_dir / f"backup_manifest_{mode}.json"

    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        proposals = fetch_approved_proposals(connection, resolved_scan_run_id)
        execution_id = create_execution(
            connection,
            config=config,
            mode=mode,
            backup_manifest_path=backup_manifest_path,
        )
        processed = 0
        failed = 0
        manifest_items = []
        report_rows = []

        for proposal in proposals:
            source = Path(str(proposal["source_path"]))
            target = Path(str(proposal["target_path"]))
            action = "copy_to_managed_library"
            source_hash = None
            status = "ok"
            error = ""

            try:
                source_hash = sha256_file(source)
                validate_execution_item(source, target)
                if apply:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
            except Exception as exc:
                status = "error"
                error = str(exc)
                failed += 1

            processed += 1
            connection.execute(
                """
                INSERT INTO plan_execution_items (
                    execution_id,
                    proposal_id,
                    action,
                    source_path,
                    target_path,
                    source_sha256,
                    status,
                    error,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution_id,
                    int(proposal["proposal_id"]),
                    action,
                    str(source),
                    str(target),
                    source_hash,
                    status,
                    error or None,
                    utc_now(),
                ),
            )
            report_rows.append({
                "proposal_id": int(proposal["proposal_id"]),
                "action": action,
                "source_path": str(source),
                "target_path": str(target),
                "mode": mode,
                "status": status,
                "error": error,
            })
            manifest_items.append({
                "proposal_id": int(proposal["proposal_id"]),
                "source_path": str(source),
                "target_path": str(target),
                "source_sha256": source_hash,
                "mode": mode,
                "status": status,
            })

        write_execution_report(report_path, report_rows)
        write_backup_manifest(
            backup_manifest_path,
            execution_id=execution_id,
            mode=mode,
            items=manifest_items,
        )
        complete_execution(
            connection,
            execution_id=execution_id,
            status="success" if failed == 0 else "partial",
            processed_count=processed,
            failed_count=failed,
            backup_manifest_path=backup_manifest_path,
        )
        log_audit(
            connection=connection,
            command="execute-plan",
            args={
                "workspace": str(config.workspace),
                "mode": mode,
                "scan_run_id": resolved_scan_run_id,
            },
            status="success" if failed == 0 else "partial",
            processed_count=processed,
            failed_count=failed,
            report_paths=[str(report_path), str(backup_manifest_path)],
            message="完成治理计划执行模拟或受控复制。",
        )

    return ExecutionSummary(
        execution_id=execution_id,
        mode=mode,
        processed=processed,
        failed=failed,
        report_path=report_path,
        backup_manifest_path=backup_manifest_path,
    )


def generate_rollback_plan(
    config: NasConfig,
    execution_id: int,
) -> RollbackSummary:
    config.ensure_workspace_dirs()
    path = config.reviewed_plan_dir / f"rollback_plan_execution_{execution_id}.csv"
    with connect(config.db_path) as connection:
        rows = connection.execute(
            """
            SELECT target_path, source_path, source_sha256, status
            FROM plan_execution_items
            WHERE execution_id = ?
              AND status = 'ok'
            ORDER BY id
            """,
            (execution_id,),
        ).fetchall()
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "rollback_action",
                    "target_path_to_remove",
                    "original_source_path",
                    "source_sha256",
                    "note",
                ],
            )
            writer.writeheader()
            for row in rows:
                writer.writerow({
                    "rollback_action": "remove_copied_target",
                    "target_path_to_remove": row["target_path"],
                    "original_source_path": row["source_path"],
                    "source_sha256": row["source_sha256"],
                    "note": "本项目执行采用 copy2，不删除原始文件；回滚只需人工确认后移除正式库副本。",
                })

        log_audit(
            connection=connection,
            command="rollback-plan",
            args={
                "workspace": str(config.workspace),
                "execution_id": execution_id,
            },
            status="success",
            processed_count=len(rows),
            failed_count=0,
            report_paths=[str(path)],
            message="完成回滚计划生成。",
        )

    return RollbackSummary(
        execution_id=execution_id,
        rollback_plan_path=path,
        items=len(rows),
    )


def fetch_approved_proposals(connection, scan_run_id: int):
    return connection.execute(
        """
        SELECT
            mp.id AS proposal_id,
            mp.source_path,
            mp.target_path
        FROM migration_proposals mp
        JOIN files f ON f.id = mp.file_id
        WHERE f.scan_run_id = ?
          AND mp.status = 'approved'
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ).fetchall()


def validate_execution_item(source: Path, target: Path) -> None:
    if not source.exists():
        raise FileNotFoundError(f"源文件不存在: {source}")
    if not source.is_file():
        raise ValueError(f"源路径不是文件: {source}")
    if target.exists():
        raise FileExistsError(f"目标路径已存在: {target}")
    if len(str(target)) > MAX_TARGET_PATH_LENGTH:
        raise ValueError(f"目标路径过长: {target}")


def create_execution(
    connection,
    config: NasConfig,
    mode: str,
    backup_manifest_path: Path,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO plan_executions (
            started_at,
            workspace,
            mode,
            status,
            backup_manifest_path
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            str(config.workspace),
            mode,
            "running",
            str(backup_manifest_path),
        ),
    )
    connection.commit()
    return int(cursor.lastrowid)


def complete_execution(
    connection,
    execution_id: int,
    status: str,
    processed_count: int,
    failed_count: int,
    backup_manifest_path: Path,
) -> None:
    connection.execute(
        """
        UPDATE plan_executions
        SET completed_at = ?,
            status = ?,
            processed_count = ?,
            failed_count = ?,
            backup_manifest_path = ?
        WHERE id = ?
        """,
        (
            utc_now(),
            status,
            processed_count,
            failed_count,
            str(backup_manifest_path),
            execution_id,
        ),
    )
    connection.commit()


def write_execution_report(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "proposal_id",
                "action",
                "source_path",
                "target_path",
                "mode",
                "status",
                "error",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)


def write_backup_manifest(
    path: Path,
    execution_id: int,
    mode: str,
    items: list[dict[str, object]],
) -> None:
    payload = {
        "execution_id": execution_id,
        "mode": mode,
        "created_at": utc_now(),
        "note": "apply 模式使用 copy2 写入正式库，不删除原始导入区文件。",
        "items": items,
    }
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

