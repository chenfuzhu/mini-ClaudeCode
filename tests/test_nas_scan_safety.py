import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

import nas_governance.nas.scanner as scanner
from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import (
    SCHEMA_VERSION,
    complete_scan_run,
    connect,
    create_scan_run,
    latest_scan_run_id,
)
from nas_governance.nas.fingerprint import fingerprint_scan
from nas_governance.nas.locking import WorkspaceLockError, workspace_lock
from nas_governance.nas.text_extract import extract_text_for_scan


def test_database_context_migrates_and_really_closes(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.sqlite"
    legacy = sqlite3.connect(db_path)
    legacy.execute("CREATE TABLE legacy_marker (id INTEGER PRIMARY KEY)")
    legacy.commit()
    legacy.close()

    with connect(db_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }

    assert version == SCHEMA_VERSION
    assert {"legacy_marker", "scan_runs", "scan_errors"} <= tables
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


def test_database_rejects_unknown_future_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "future.sqlite"
    connection = sqlite3.connect(db_path)
    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    connection.close()

    with pytest.raises(RuntimeError, match="schema"):
        with connect(db_path):
            pass


def test_latest_scan_ignores_running_and_failed_runs_by_default(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "inventory.sqlite"
    with connect(db_path) as connection:
        successful = create_scan_run(connection, tmp_path, tmp_path, "scan")
        complete_scan_run(connection, successful, "success", 0, 0)
        partial = create_scan_run(connection, tmp_path, tmp_path, "scan")
        complete_scan_run(connection, partial, "partial", 1, 1)
        failed = create_scan_run(connection, tmp_path, tmp_path, "scan")
        complete_scan_run(connection, failed, "failed", 0, 1)
        running = create_scan_run(connection, tmp_path, tmp_path, "scan")

        assert latest_scan_run_id(connection) == partial
        assert latest_scan_run_id(
            connection,
            require_completed=False,
        ) == running


def test_scan_skips_all_symlinks_and_records_each_error(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    config = NasConfig.from_workspace(workspace)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    (raw / "inside.txt").write_text("inside", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    (raw / "file-link").symlink_to(outside / "secret.txt")
    (raw / "directory-link").symlink_to(outside, target_is_directory=True)
    (raw / "cycle-link").symlink_to(raw, target_is_directory=True)

    summary = scanner.scan_workspace(config)

    assert summary.files_scanned == 1
    assert summary.errors == 3
    with closing(sqlite3.connect(config.db_path)) as connection:
        paths = {
            row[0]
            for row in connection.execute(
                "SELECT relative_path FROM files WHERE scan_run_id = ?",
                (summary.scan_run_id,),
            )
        }
        errors = list(
            connection.execute(
                """
                SELECT path, phase, error_type, message
                FROM scan_errors
                WHERE scan_run_id = ?
                ORDER BY path
                """,
                (summary.scan_run_id,),
            )
        )

    assert paths == {"inside.txt"}
    assert {row[0] for row in errors} == {
        "cycle-link",
        "directory-link",
        "file-link",
    }
    assert all(row[1] == "walk" for row in errors)
    assert all(row[2] == "SymlinkSkippedError" for row in errors)
    assert all("符号链接" in row[3] for row in errors)


def test_interrupted_scan_is_failed_and_only_committed_batches_survive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    for index in range(3):
        (raw / f"{index}.txt").write_text(str(index), encoding="utf-8")

    original_insert = scanner.insert_file_record
    calls = 0

    def interrupt_on_third(*args, **kwargs) -> None:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise KeyboardInterrupt("test interruption")
        original_insert(*args, **kwargs)

    monkeypatch.setattr(scanner, "SCAN_BATCH_SIZE", 2)
    monkeypatch.setattr(scanner, "insert_file_record", interrupt_on_third)

    with pytest.raises(KeyboardInterrupt, match="test interruption"):
        scanner.scan_workspace(config)

    with closing(sqlite3.connect(config.db_path)) as connection:
        run = connection.execute(
            """
            SELECT id, status, completed_at, files_scanned, errors
            FROM scan_runs
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()
        assert run is not None
        error = connection.execute(
            """
            SELECT phase, error_type, message
            FROM scan_errors
            WHERE scan_run_id = ?
            """,
            (run[0],),
        ).fetchone()
        audit_status = connection.execute(
            "SELECT status FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()[0]

    assert run[1] == "failed"
    assert run[2] is not None
    assert run[3:] == (2, 1)
    assert error == ("interrupted", "KeyboardInterrupt", "test interruption")
    assert audit_status == "failed"


def test_workspace_lock_is_reentrant_for_pipeline_but_exclusive_between_threads(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    config.raw_import_path.mkdir(parents=True)
    (config.raw_import_path / "note.txt").write_text("note", encoding="utf-8")

    def contend() -> bool:
        try:
            with workspace_lock(tmp_path, operation="contender"):
                return False
        except WorkspaceLockError:
            return True

    with workspace_lock(tmp_path, operation="pipeline"):
        # scan_workspace acquires the same lock again in this owning thread.
        summary = scanner.scan_workspace(config)
        with ThreadPoolExecutor(max_workers=1) as executor:
            blocked = executor.submit(contend).result(timeout=5)

    assert summary.files_scanned == 1
    assert blocked is True


def test_workspace_lock_refuses_symlink_lock_file(tmp_path: Path) -> None:
    inventory = tmp_path / "01_inventory"
    inventory.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("must remain unchanged", encoding="utf-8")
    (inventory / ".workspace.lock").symlink_to(victim)

    with pytest.raises(WorkspaceLockError, match="安全打开"):
        with workspace_lock(tmp_path, operation="scan"):
            pass

    assert victim.read_text(encoding="utf-8") == "must remain unchanged"


def test_post_scan_parent_symlink_swap_cannot_escape_raw_root(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path / "workspace")
    source = config.raw_import_path / "dept" / "report.txt"
    source.parent.mkdir(parents=True)
    source.write_text("inside", encoding="utf-8")
    scan = scanner.scan_workspace(config)

    original_directory = config.raw_import_path / "dept-original"
    source.parent.rename(original_directory)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "report.txt").write_text("outside secret", encoding="utf-8")
    (config.raw_import_path / "dept").symlink_to(
        outside,
        target_is_directory=True,
    )

    fingerprint = fingerprint_scan(config, scan.scan_run_id)
    extraction = extract_text_for_scan(config, scan.scan_run_id)

    assert fingerprint.processed == 0
    assert fingerprint.errors == 1
    assert extraction.processed == 0
    assert extraction.errors == 1
    with connect(config.db_path) as connection:
        assert connection.execute(
            "SELECT status FROM file_hashes"
        ).fetchone()["status"] == "error"
        assert connection.execute(
            "SELECT status FROM text_extracts"
        ).fetchone()["status"] == "error"


def test_post_scan_fifo_replacement_is_rejected_without_blocking(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    source = config.raw_import_path / "report.txt"
    source.parent.mkdir(parents=True)
    source.write_text("regular", encoding="utf-8")
    scan = scanner.scan_workspace(config)
    source.unlink()
    os.mkfifo(source)

    fingerprint = fingerprint_scan(config, scan.scan_run_id)
    extraction = extract_text_for_scan(config, scan.scan_run_id)

    assert fingerprint.errors == 1
    assert extraction.errors == 1
