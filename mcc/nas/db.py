import json
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    initialize_schema(connection)
    return connection


def initialize_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            workspace TEXT NOT NULL,
            raw_import_path TEXT NOT NULL,
            command TEXT NOT NULL,
            status TEXT NOT NULL,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            errors INTEGER NOT NULL DEFAULT 0,
            report_paths_json TEXT NOT NULL DEFAULT '[]'
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
                ON DELETE CASCADE,
            relative_path TEXT NOT NULL,
            name TEXT NOT NULL,
            stem TEXT NOT NULL,
            suffix TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            mtime REAL NOT NULL,
            mtime_iso TEXT NOT NULL,
            mode TEXT NOT NULL,
            owner TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            is_parseable INTEGER NOT NULL,
            parser_status TEXT NOT NULL,
            error TEXT,
            UNIQUE(scan_run_id, relative_path)
        );

        CREATE TABLE IF NOT EXISTS file_hashes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL REFERENCES files(id)
                ON DELETE CASCADE,
            algorithm TEXT NOT NULL,
            hexdigest TEXT,
            status TEXT NOT NULL,
            error TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(file_id, algorithm)
        );

        CREATE TABLE IF NOT EXISTS text_extracts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL REFERENCES files(id)
                ON DELETE CASCADE,
            status TEXT NOT NULL,
            text TEXT NOT NULL,
            summary TEXT NOT NULL,
            keywords TEXT NOT NULL,
            char_count INTEGER NOT NULL,
            error TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(file_id)
        );

        CREATE TABLE IF NOT EXISTS duplicate_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
                ON DELETE CASCADE,
            group_type TEXT NOT NULL,
            group_key TEXT NOT NULL,
            confidence REAL NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS duplicate_group_members (
            group_id INTEGER NOT NULL REFERENCES duplicate_groups(id)
                ON DELETE CASCADE,
            file_id INTEGER NOT NULL REFERENCES files(id)
                ON DELETE CASCADE,
            role TEXT NOT NULL,
            PRIMARY KEY(group_id, file_id)
        );

        CREATE TABLE IF NOT EXISTS classification_suggestions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL REFERENCES files(id)
                ON DELETE CASCADE,
            suggested_owner TEXT NOT NULL,
            suggested_doc_type TEXT NOT NULL,
            suggested_year TEXT NOT NULL,
            suggested_topic TEXT NOT NULL,
            confidence REAL NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(file_id)
        );

        CREATE TABLE IF NOT EXISTS migration_proposals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL REFERENCES files(id)
                ON DELETE CASCADE,
            source_path TEXT NOT NULL,
            target_path TEXT NOT NULL,
            suggested_filename TEXT NOT NULL,
            status TEXT NOT NULL,
            confidence REAL NOT NULL,
            reason TEXT NOT NULL,
            needs_review INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(file_id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            command TEXT NOT NULL,
            args_json TEXT NOT NULL,
            status TEXT NOT NULL,
            processed_count INTEGER NOT NULL,
            failed_count INTEGER NOT NULL,
            report_paths_json TEXT NOT NULL,
            message TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS plan_executions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            workspace TEXT NOT NULL,
            mode TEXT NOT NULL,
            status TEXT NOT NULL,
            plan_path TEXT,
            backup_manifest_path TEXT,
            processed_count INTEGER NOT NULL DEFAULT 0,
            failed_count INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS plan_execution_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            execution_id INTEGER NOT NULL REFERENCES plan_executions(id)
                ON DELETE CASCADE,
            proposal_id INTEGER NOT NULL REFERENCES migration_proposals(id),
            action TEXT NOT NULL,
            source_path TEXT NOT NULL,
            target_path TEXT NOT NULL,
            source_sha256 TEXT,
            status TEXT NOT NULL,
            error TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS llm_classification_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cache_key TEXT NOT NULL UNIQUE,
            model_identity TEXT NOT NULL,
            prompt_version TEXT NOT NULL,
            context_json TEXT NOT NULL,
            result_json TEXT,
            status TEXT NOT NULL,
            error TEXT,
            created_at TEXT NOT NULL
        );
        """
    )
    connection.commit()


def create_scan_run(
    connection: sqlite3.Connection,
    workspace: Path,
    raw_import_path: Path,
    command: str,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO scan_runs (
            started_at,
            workspace,
            raw_import_path,
            command,
            status
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            str(workspace),
            str(raw_import_path),
            command,
            "running",
        ),
    )
    connection.commit()
    return int(cursor.lastrowid)


def complete_scan_run(
    connection: sqlite3.Connection,
    scan_run_id: int,
    status: str,
    files_scanned: int,
    errors: int,
    report_paths: Iterable[str] = (),
) -> None:
    connection.execute(
        """
        UPDATE scan_runs
        SET completed_at = ?,
            status = ?,
            files_scanned = ?,
            errors = ?,
            report_paths_json = ?
        WHERE id = ?
        """,
        (
            utc_now(),
            status,
            files_scanned,
            errors,
            json.dumps(list(report_paths), ensure_ascii=False),
            scan_run_id,
        ),
    )
    connection.commit()


def latest_scan_run_id(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT id FROM scan_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        raise RuntimeError("没有可用的扫描记录，请先运行 mcc nas scan。")
    return int(row["id"])


def fetch_files(
    connection: sqlite3.Connection,
    scan_run_id: int,
) -> list[sqlite3.Row]:
    return list(
        connection.execute(
            """
            SELECT *
            FROM files
            WHERE scan_run_id = ?
            ORDER BY relative_path
            """,
            (scan_run_id,),
        )
    )


def delete_derived_for_scan(
    connection: sqlite3.Connection,
    scan_run_id: int,
) -> None:
    connection.execute(
        """
        DELETE FROM duplicate_groups
        WHERE scan_run_id = ?
        """,
        (scan_run_id,),
    )
    file_ids = [
        int(row["id"])
        for row in fetch_files(connection, scan_run_id)
    ]
    if file_ids:
        placeholders = ",".join("?" for _ in file_ids)
        connection.execute(
            f"""
            DELETE FROM classification_suggestions
            WHERE file_id IN ({placeholders})
            """,
            file_ids,
        )
        connection.execute(
            f"""
            DELETE FROM migration_proposals
            WHERE file_id IN ({placeholders})
            """,
            file_ids,
        )
    connection.commit()


def log_audit(
    connection: sqlite3.Connection,
    command: str,
    args: dict[str, Any],
    status: str,
    processed_count: int,
    failed_count: int,
    message: str,
    report_paths: Iterable[str] = (),
) -> None:
    connection.execute(
        """
        INSERT INTO audit_logs (
            created_at,
            command,
            args_json,
            status,
            processed_count,
            failed_count,
            report_paths_json,
            message
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            command,
            json.dumps(args, ensure_ascii=False, sort_keys=True),
            status,
            processed_count,
            failed_count,
            json.dumps(list(report_paths), ensure_ascii=False),
            message,
        ),
    )
    connection.commit()
