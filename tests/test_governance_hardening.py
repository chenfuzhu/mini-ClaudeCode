import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect
from nas_governance.nas.governance import (
    approve_plan_from_csv,
    execute_plan,
    generate_rollback_plan,
)
from nas_governance.nas.pipeline import analyze_workspace
from nas_governance.nas.versioned_plans import review_plan_item


def test_apply_rejects_source_that_changed_after_scan(tmp_path: Path) -> None:
    config = prepare_approved_plan(tmp_path / "workspace", {"report.txt": "v1"})
    source = config.raw_import_path / "report.txt"
    source.write_text("v2", encoding="utf-8")

    summary = execute_plan(config, apply=True)

    assert summary.processed == 1
    assert summary.failed == 1
    assert not any(path.is_file() for path in config.managed_library_dir.rglob("*"))
    assert "SHA-256 与扫描记录不一致" in summary.report_path.read_text(
        encoding="utf-8"
    )


def test_apply_rejects_source_symlink_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    config = prepare_approved_plan(workspace, {"report.txt": "same bytes"})
    outside_source = tmp_path / "outside.txt"
    outside_source.write_text("same bytes", encoding="utf-8")
    source = config.raw_import_path / "report.txt"
    source.unlink()
    source.symlink_to(outside_source)

    summary = execute_plan(config, apply=True)

    assert summary.failed == 1
    assert not any(path.is_file() for path in config.managed_library_dir.rglob("*"))
    assert "源文件越过允许边界" in summary.report_path.read_text(encoding="utf-8")


def test_apply_rejects_target_parent_symlink_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    config = prepare_approved_plan(workspace, {"report.txt": "sensitive"})
    outside_directory = tmp_path / "outside"
    outside_directory.mkdir()
    config.managed_library_dir.mkdir(exist_ok=True)
    escaped_parent = config.managed_library_dir / "escaped"
    escaped_parent.symlink_to(outside_directory, target_is_directory=True)
    escaped_target = escaped_parent / "copied.txt"
    update_all_proposals(config, target_path=str(escaped_target))

    summary = execute_plan(config, apply=True)

    assert summary.failed == 1
    assert not (outside_directory / "copied.txt").exists()
    assert "目标文件越过允许边界" in summary.report_path.read_text(encoding="utf-8")


def test_apply_rejects_managed_library_root_symlink(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    config = prepare_approved_plan(workspace, {"report.txt": "sensitive"})
    outside_directory = tmp_path / "outside-root"
    outside_directory.mkdir()
    config.managed_library_dir.rmdir()
    config.managed_library_dir.symlink_to(
        outside_directory,
        target_is_directory=True,
    )

    summary = execute_plan(config, apply=True)

    assert summary.failed == 1
    assert not any(outside_directory.iterdir())
    assert "正式库根目录不能是符号链接" in summary.report_path.read_text(
        encoding="utf-8"
    )


def test_review_rejects_duplicate_approved_targets(tmp_path: Path) -> None:
    config = prepare_approved_plan(
        tmp_path / "workspace",
        {"one.txt": "one", "two.txt": "two"},
    )
    shared_target = config.managed_library_dir / "shared" / "same.txt"
    with pytest.raises(ValueError, match="重复目标路径"):
        update_all_proposals(config, target_path=str(shared_target))

    assert not shared_target.exists()


def test_preflight_does_not_overwrite_existing_target(tmp_path: Path) -> None:
    config = prepare_approved_plan(tmp_path / "workspace", {"report.txt": "new"})
    target = approved_targets(config)[0]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("keep", encoding="utf-8")

    summary = execute_plan(config, apply=True)

    assert summary.failed == 1
    assert target.read_text(encoding="utf-8") == "keep"
    assert "目标路径已存在" in summary.report_path.read_text(encoding="utf-8")


def test_failed_copy_cleans_temporary_and_target_files(tmp_path: Path) -> None:
    config = prepare_approved_plan(
        tmp_path / "workspace",
        {"report.txt": "original"},
    )
    target = approved_targets(config)[0]

    def write_corrupt_copy(_source: Path, destination: Path) -> None:
        Path(destination).write_text("corrupt", encoding="utf-8")

    with patch("nas_governance.nas.governance.shutil.copy2", side_effect=write_corrupt_copy):
        summary = execute_plan(config, apply=True)

    assert summary.failed == 1
    assert not target.exists()
    assert not list(config.managed_library_dir.rglob("*.tmp"))
    assert "临时副本 SHA-256 校验失败" in summary.report_path.read_text(
        encoding="utf-8"
    )


def test_apply_is_all_or_nothing_when_any_preflight_item_fails(
    tmp_path: Path,
) -> None:
    config = prepare_approved_plan(
        tmp_path / "workspace",
        {"one.txt": "one", "two.txt": "two"},
    )
    (config.raw_import_path / "one.txt").write_text("changed", encoding="utf-8")

    summary = execute_plan(config, apply=True)

    assert summary.processed == 2
    assert summary.failed == 2
    assert not any(path.is_file() for path in config.managed_library_dir.rglob("*"))
    assert "整批计划预检失败" in summary.report_path.read_text(encoding="utf-8")


def test_atomic_publish_never_overwrites_concurrently_created_target(
    tmp_path: Path,
) -> None:
    config = prepare_approved_plan(tmp_path / "workspace", {"report.txt": "source"})
    target = approved_targets(config)[0]
    original_link = os.link

    def create_competing_target(source: Path, destination: Path) -> None:
        Path(destination).write_text("competing writer", encoding="utf-8")
        original_link(source, destination)

    with patch("nas_governance.nas.governance.os.link", side_effect=create_competing_target):
        summary = execute_plan(config, apply=True)

    assert summary.failed == 1
    assert target.read_text(encoding="utf-8") == "competing writer"


def test_execution_journal_survives_report_write_failure(tmp_path: Path) -> None:
    config = prepare_approved_plan(tmp_path / "workspace", {"report.txt": "source"})

    with patch(
        "nas_governance.nas.governance.write_execution_report",
        side_effect=OSError("reports filesystem full"),
    ):
        with pytest.raises(OSError, match="filesystem full"):
            execute_plan(config, apply=True)

    copied = list(config.managed_library_dir.rglob("*.txt"))
    assert len(copied) == 1
    with connect(config.db_path) as connection:
        execution = connection.execute(
            "SELECT id, status FROM plan_executions ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert execution is not None
        item = connection.execute(
            """
            SELECT status, target_path
            FROM plan_execution_items
            WHERE execution_id = ?
            """,
            (int(execution["id"]),),
        ).fetchone()
    assert execution["status"] == "failed"
    assert item is not None
    assert item["status"] == "ok"
    assert Path(item["target_path"]) == copied[0]
    assert generate_rollback_plan(config, int(execution["id"])).items == 1


def test_execution_artifacts_are_unique_and_dry_run_cannot_rollback(
    tmp_path: Path,
) -> None:
    config = prepare_approved_plan(tmp_path / "workspace", {"report.txt": "v1"})

    first = execute_plan(config, apply=False)
    second = execute_plan(config, apply=False)

    assert first.report_path != second.report_path
    assert first.backup_manifest_path != second.backup_manifest_path
    assert str(first.execution_id) in first.report_path.name
    assert str(first.execution_id) in first.backup_manifest_path.name
    assert first.report_path.exists()
    assert first.backup_manifest_path.exists()
    manifest = json.loads(first.backup_manifest_path.read_text(encoding="utf-8"))
    assert manifest["items"][0]["status"] == "validated"
    assert manifest["items"][0]["rollback_eligible"] is False

    with pytest.raises(ValueError, match="dry-run"):
        generate_rollback_plan(config, first.execution_id)
    with pytest.raises(ValueError, match="执行记录不存在"):
        generate_rollback_plan(config, 999_999)


def prepare_approved_plan(
    workspace: Path,
    files: dict[str, str],
) -> NasConfig:
    config = NasConfig.from_workspace(workspace)
    config.raw_import_path.mkdir(parents=True)
    for relative_path, content in files.items():
        source = config.raw_import_path / relative_path
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(content, encoding="utf-8")

    analyze_workspace(config)
    plan_path = config.output_reports_dir / "migration_plan.csv"
    approve_csv_rows(plan_path)
    approval = approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="test-reviewer",
    )
    assert approval.skipped == 0
    return config


def update_all_proposals(config: NasConfig, **values: str) -> None:
    assert set(values) == {"target_path"}
    with connect(config.db_path) as connection:
        rows = connection.execute(
            """
            SELECT id, plan_id, row_version, status
            FROM governance_plan_items
            ORDER BY id
            """
        ).fetchall()
        for row in rows:
            review_plan_item(
                connection,
                plan_id=str(row["plan_id"]),
                plan_item_id=int(row["id"]),
                expected_row_version=int(row["row_version"]),
                new_status=str(row["status"]),
                new_target_path=values["target_path"],
                reviewer="test-reviewer",
                comment="test target override",
            )
        connection.commit()


def approved_targets(config: NasConfig) -> list[Path]:
    with closing(sqlite3.connect(config.db_path)) as connection:
        rows = connection.execute(
            "SELECT target_path FROM governance_plan_items ORDER BY id"
        ).fetchall()
    return [Path(row[0]) for row in rows]


def approve_csv_rows(path: Path) -> None:
    import csv

    with path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        fieldnames = reader.fieldnames
        assert fieldnames is not None
        rows = list(reader)
    for row in rows:
        row["status"] = "approved"
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
