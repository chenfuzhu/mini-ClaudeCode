import getpass
import json
import socket
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nas_governance.nas.security import (
    chained_digest,
    current_integrity_settings,
    ensure_private_directory,
    ensure_private_file,
    redact_text,
)

SCHEMA_VERSION = 6


_BASE_SCHEMA_SQL = """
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


_SCAN_ERRORS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
        ON DELETE CASCADE,
    path TEXT NOT NULL,
    phase TEXT NOT NULL,
    error_type TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_errors_scan_run_id
    ON scan_errors(scan_run_id);

CREATE INDEX IF NOT EXISTS idx_scan_runs_completed_status
    ON scan_runs(status, completed_at, id);
"""


_GOVERNANCE_V2_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS quality_gate_results (
    scan_run_id INTEGER PRIMARY KEY REFERENCES scan_runs(id)
        ON DELETE CASCADE,
    passed INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    evaluated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS document_security (
    file_id INTEGER PRIMARY KEY REFERENCES files(id)
        ON DELETE CASCADE,
    sensitivity_level TEXT NOT NULL,
    redaction_count INTEGER NOT NULL DEFAULT 0,
    redaction_categories_json TEXT NOT NULL DEFAULT '[]',
    external_llm_allowed INTEGER NOT NULL DEFAULT 0,
    classified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS governance_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id TEXT NOT NULL UNIQUE,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
        ON DELETE CASCADE,
    status TEXT NOT NULL,
    source_snapshot_sha256 TEXT NOT NULL,
    model_identity TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    quality_gate_passed INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    supersedes_plan_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_governance_plans_scan
    ON governance_plans(scan_run_id, id DESC);

CREATE TABLE IF NOT EXISTS governance_plan_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id TEXT NOT NULL REFERENCES governance_plans(plan_id)
        ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES files(id)
        ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    source_path TEXT NOT NULL,
    target_path TEXT NOT NULL,
    suggested_filename TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence REAL NOT NULL,
    needs_review INTEGER NOT NULL,
    reason TEXT NOT NULL,
    row_version INTEGER NOT NULL DEFAULT 1,
    reviewer TEXT,
    review_comment TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(plan_id, file_id)
);

CREATE INDEX IF NOT EXISTS idx_governance_plan_items_status
    ON governance_plan_items(plan_id, status);

CREATE INDEX IF NOT EXISTS idx_governance_plan_items_target
    ON governance_plan_items(plan_id, target_path);

CREATE TABLE IF NOT EXISTS plan_review_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id TEXT NOT NULL REFERENCES governance_plans(plan_id)
        ON DELETE CASCADE,
    plan_item_id INTEGER NOT NULL REFERENCES governance_plan_items(id)
        ON DELETE CASCADE,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    previous_target_path TEXT NOT NULL,
    new_target_path TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    comment TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    reviewed_at TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

ALTER TABLE audit_logs ADD COLUMN actor TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN previous_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN integrity_version INTEGER NOT NULL DEFAULT 1;

CREATE VIRTUAL TABLE IF NOT EXISTS document_search USING fts5(
    relative_path,
    name,
    summary,
    keywords,
    target_path,
    tokenize='unicode61 remove_diacritics 2'
);
"""


_VERSIONED_PLANS_V4_SCHEMA_SQL = """
ALTER TABLE governance_plans
    ADD COLUMN plan_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE plan_executions
    ADD COLUMN plan_id TEXT REFERENCES governance_plans(plan_id);

ALTER TABLE plan_executions
    ADD COLUMN plan_version INTEGER NOT NULL DEFAULT 0;

ALTER TABLE plan_execution_items
    ADD COLUMN plan_item_id INTEGER REFERENCES governance_plan_items(id);

UPDATE governance_plans AS current
SET plan_version = (
    SELECT COUNT(*)
    FROM governance_plans AS older
    WHERE older.scan_run_id = current.scan_run_id
      AND older.id <= current.id
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_governance_plans_scan_version
    ON governance_plans(scan_run_id, plan_version);

CREATE TRIGGER IF NOT EXISTS governance_plans_immutable_update
BEFORE UPDATE OF
    plan_id,
    plan_version,
    scan_run_id,
    source_snapshot_sha256,
    model_identity,
    prompt_version,
    quality_gate_passed,
    created_at,
    supersedes_plan_id
ON governance_plans
BEGIN
    SELECT RAISE(ABORT, 'governance plan snapshot is immutable');
END;

CREATE TRIGGER IF NOT EXISTS governance_plans_immutable_delete
BEFORE DELETE ON governance_plans
BEGIN
    SELECT RAISE(ABORT, 'governance plan snapshot is immutable');
END;

CREATE TRIGGER IF NOT EXISTS governance_plan_items_immutable_source
BEFORE UPDATE OF
    plan_id,
    file_id,
    relative_path,
    source_path,
    source_sha256,
    suggested_filename,
    confidence,
    reason,
    created_at
ON governance_plan_items
BEGIN
    SELECT RAISE(ABORT, 'governance plan source fields are immutable');
END;

CREATE TRIGGER IF NOT EXISTS governance_plan_items_immutable_delete
BEFORE DELETE ON governance_plan_items
BEGIN
    SELECT RAISE(ABORT, 'governance plan items are immutable');
END;

CREATE TRIGGER IF NOT EXISTS plan_review_events_append_only_update
BEFORE UPDATE ON plan_review_events
BEGIN
    SELECT RAISE(ABORT, 'plan review events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS plan_review_events_append_only_delete
BEFORE DELETE ON plan_review_events
BEGIN
    SELECT RAISE(ABORT, 'plan review events are append-only');
END;
"""


_INTEGRITY_V5_SCHEMA_SQL = """
ALTER TABLE audit_logs
    ADD COLUMN key_id TEXT NOT NULL DEFAULT '';

ALTER TABLE plan_review_events
    ADD COLUMN integrity_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE plan_review_events
    ADD COLUMN key_id TEXT NOT NULL DEFAULT '';
"""


_LLM_CONSENT_V6_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS llm_consent_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
        ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    model_identity TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    allow_restricted INTEGER NOT NULL,
    eligible_file_count INTEGER NOT NULL,
    redacted_metadata_only INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_llm_consent_events_scan
    ON llm_consent_events(scan_run_id, id DESC);
"""


_MIGRATIONS = {
    1: _BASE_SCHEMA_SQL,
    2: _SCAN_ERRORS_SCHEMA_SQL,
    3: _GOVERNANCE_V2_SCHEMA_SQL,
    4: _VERSIONED_PLANS_V4_SCHEMA_SQL,
    5: _INTEGRITY_V5_SCHEMA_SQL,
    6: _LLM_CONSENT_V6_SCHEMA_SQL,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open an initialized database and always close it on context exit."""
    ensure_private_directory(db_path.parent)
    connection = sqlite3.connect(db_path, timeout=30)
    ensure_private_file(db_path)
    connection.row_factory = sqlite3.Row
    try:
        initialize_schema(connection)
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Apply ordered, transactional schema migrations up to this build."""
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    current_version = _schema_version(connection)
    if current_version > SCHEMA_VERSION:
        raise RuntimeError(
            "数据库 schema 版本高于当前程序支持的版本: "
            f"database={current_version}, supported={SCHEMA_VERSION}"
        )
    if current_version == SCHEMA_VERSION:
        return

    connection.execute("BEGIN IMMEDIATE")
    try:
        # Re-read after acquiring the write lock in case another process migrated it.
        current_version = _schema_version(connection)
        if current_version > SCHEMA_VERSION:
            raise RuntimeError(
                "数据库 schema 版本高于当前程序支持的版本: "
                f"database={current_version}, supported={SCHEMA_VERSION}"
            )
        for version in range(current_version + 1, SCHEMA_VERSION + 1):
            script = _MIGRATIONS.get(version)
            if script is None:
                raise RuntimeError(f"缺少数据库 migration: {version}")
            for statement in _iter_sql_statements(script):
                connection.execute(statement)
            connection.execute(f"PRAGMA user_version = {version}")
        connection.commit()
    except BaseException:
        connection.rollback()
        raise


def _schema_version(connection: sqlite3.Connection) -> int:
    row = connection.execute("PRAGMA user_version").fetchone()
    assert row is not None
    return int(row[0])


def _iter_sql_statements(script: str) -> Iterator[str]:
    pending: list[str] = []
    for line in script.splitlines(keepends=True):
        pending.append(line)
        statement = "".join(pending).strip()
        if statement and sqlite3.complete_statement(statement):
            yield statement
            pending.clear()
    if "".join(pending).strip():
        raise RuntimeError("数据库 migration 包含不完整的 SQL 语句。")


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
    if cursor.lastrowid is None:
        raise RuntimeError("创建扫描记录失败。")
    return int(cursor.lastrowid)


def complete_scan_run(
    connection: sqlite3.Connection,
    scan_run_id: int,
    status: str,
    files_scanned: int,
    errors: int,
    report_paths: Iterable[str] = (),
) -> None:
    if status not in {"success", "partial", "failed"}:
        raise ValueError(f"不支持的扫描终态: {status}")
    cursor = connection.execute(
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
    if cursor.rowcount != 1:
        raise RuntimeError(f"扫描记录不存在: {scan_run_id}")
    connection.commit()


def latest_scan_run_id(
    connection: sqlite3.Connection,
    *,
    require_completed: bool = True,
) -> int:
    if require_completed:
        row = connection.execute(
            """
            SELECT id
            FROM scan_runs
            WHERE status IN ('success', 'partial')
              AND completed_at IS NOT NULL
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()
    else:
        row = connection.execute(
            "SELECT id FROM scan_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if row is None:
        qualifier = "已完成的" if require_completed else ""
        raise RuntimeError(
            f"没有可用的{qualifier}扫描记录，请先运行 nga scan。"
        )
    return int(row["id"])


def record_scan_error(
    connection: sqlite3.Connection,
    scan_run_id: int,
    path: str | Path,
    phase: str,
    error: BaseException,
) -> None:
    """Persist one structured scan error in the caller's transaction."""
    message = str(error).strip() or repr(error)
    connection.execute(
        """
        INSERT INTO scan_errors (
            scan_run_id,
            path,
            phase,
            error_type,
            message,
            created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            scan_run_id,
            str(path),
            phase,
            type(error).__name__,
            message,
            utc_now(),
        ),
    )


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
    # Serialize tail lookup and append so concurrent commands cannot fork the
    # hash chain. Callers treat audit append as a stage boundary.
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")
    created_at = utc_now()
    actor = f"{getpass.getuser()}@{socket.gethostname()}"
    integrity_version, integrity_key, key_id = current_integrity_settings()
    safe_args = _redact_audit_value(args)
    safe_message = redact_text(message).text
    safe_report_paths = [
        redact_text(str(path)).text
        for path in report_paths
    ]
    previous = connection.execute(
        """
        SELECT entry_hash
        FROM audit_logs
        WHERE entry_hash != ''
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    previous_hash = str(previous["entry_hash"]) if previous else ""
    payload = {
        "created_at": created_at,
        "command": command,
        "args": safe_args,
        "status": status,
        "processed_count": processed_count,
        "failed_count": failed_count,
        "report_paths": safe_report_paths,
        "message": safe_message,
        "actor": actor,
        "integrity_version": integrity_version,
    }
    if integrity_version >= 2:
        payload["key_id"] = key_id
    entry_hash = chained_digest(
        payload,
        previous_hash,
        key=integrity_key,
        use_environment_key=False,
    )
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
            message,
            actor,
            previous_hash,
            entry_hash,
            integrity_version,
            key_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            created_at,
            command,
            json.dumps(safe_args, ensure_ascii=False, sort_keys=True),
            status,
            processed_count,
            failed_count,
            json.dumps(safe_report_paths, ensure_ascii=False),
            safe_message,
            actor,
            previous_hash,
            entry_hash,
            integrity_version,
            key_id,
        ),
    )
    connection.commit()


def verify_audit_chain(connection: sqlite3.Connection) -> tuple[bool, list[int]]:
    """Verify all versioned audit entries, returning invalid row ids."""
    invalid: list[int] = []
    expected_previous = ""
    rows = connection.execute(
        """
        SELECT *
        FROM audit_logs
        WHERE entry_hash != ''
        ORDER BY id
        """
    ).fetchall()
    _current_version, current_key, current_key_id = current_integrity_settings()
    for row in rows:
        integrity_version = int(row["integrity_version"])
        payload = {
            "created_at": row["created_at"],
            "command": row["command"],
            "args": json.loads(row["args_json"]),
            "status": row["status"],
            "processed_count": int(row["processed_count"]),
            "failed_count": int(row["failed_count"]),
            "report_paths": json.loads(row["report_paths_json"]),
            "message": row["message"],
            "actor": row["actor"],
            "integrity_version": integrity_version,
        }
        if integrity_version >= 2:
            payload["key_id"] = str(row["key_id"])
        actual_previous = str(row["previous_hash"])
        expected_hash = chained_digest(
            payload,
            expected_previous,
            key=(current_key if integrity_version >= 2 else None),
            use_environment_key=False,
        )
        hash_matches = str(row["entry_hash"]) == expected_hash
        if integrity_version == 1 and not hash_matches and current_key:
            # Compatibility for records produced by builds that used an
            # environment HMAC key but did not persist an algorithm version.
            legacy_hmac = chained_digest(
                payload,
                expected_previous,
                key=current_key,
                use_environment_key=False,
            )
            hash_matches = str(row["entry_hash"]) == legacy_hmac
        key_matches = (
            integrity_version == 1
            or bool(current_key)
            and str(row["key_id"]) == current_key_id
        )
        if (
            actual_previous != expected_previous
            or not hash_matches
            or not key_matches
        ):
            invalid.append(int(row["id"]))
        expected_previous = str(row["entry_hash"])
    return not invalid, invalid


def _redact_audit_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value).text
    if isinstance(value, dict):
        return {
            str(key): _redact_audit_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_audit_value(item) for item in value]
    return value
