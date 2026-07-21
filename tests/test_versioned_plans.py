import csv
import sqlite3
from pathlib import Path

import pytest

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, verify_audit_chain
from nas_governance.nas.governance import approve_plan_from_csv, execute_plan
from nas_governance.nas.pipeline import analyze_workspace
from nas_governance.nas.planner import generate_migration_plan
from nas_governance.nas.reports import generate_reports
from nas_governance.nas.search import search_documents
from nas_governance.nas.versioned_plans import verify_plan_review_chain


def test_plan_snapshots_are_versioned_and_source_fields_are_immutable(
    tmp_path: Path,
) -> None:
    config = analyzed_workspace(tmp_path)
    with connect(config.db_path) as connection:
        first_plan = connection.execute(
            "SELECT * FROM governance_plans"
        ).fetchone()
        assert first_plan is not None
        first_item = connection.execute(
            "SELECT * FROM governance_plan_items"
        ).fetchone()
        assert first_item is not None

    second = generate_migration_plan(config)

    with connect(config.db_path) as connection:
        plans = connection.execute(
            "SELECT * FROM governance_plans ORDER BY plan_version"
        ).fetchall()
        assert [int(row["plan_version"]) for row in plans] == [1, 2]
        assert str(plans[1]["supersedes_plan_id"]) == str(plans[0]["plan_id"])
        assert second.plan_id == str(plans[1]["plan_id"])
        assert second.plan_version == 2
        assert len(str(plans[0]["source_snapshot_sha256"])) == 64
        preserved = connection.execute(
            """
            SELECT source_path, source_sha256, target_path
            FROM governance_plan_items
            WHERE id = ?
            """,
            (int(first_item["id"]),),
        ).fetchone()
        assert preserved is not None
        assert str(preserved["source_path"]) == str(first_item["source_path"])
        assert str(preserved["source_sha256"]) == str(first_item["source_sha256"])
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                "UPDATE governance_plan_items SET source_path = 'tampered' WHERE id = ?",
                (int(first_item["id"]),),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                "DELETE FROM governance_plans WHERE plan_id = ?",
                (str(first_plan["plan_id"]),),
            )


def test_review_updates_only_editable_fields_and_binds_execution(
    tmp_path: Path,
) -> None:
    config = analyzed_workspace(tmp_path)
    plan_path = config.output_reports_dir / "migration_plan.csv"
    archive_path = next(config.output_reports_dir.glob("migration_plan__*.csv"))
    archived_snapshot = archive_path.read_bytes()
    original = read_plan_rows(plan_path)[0]
    reviewed_target = config.managed_library_dir / "curated" / "renamed.txt"
    rewrite_plan(
        plan_path,
        status="approved",
        target_path=str(reviewed_target),
        review_comment="业务负责人确认归档位置",
    )

    approval = approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )

    assert approval.updated == 1
    assert approval.skipped == 0
    with connect(config.db_path) as connection:
        item = connection.execute(
            "SELECT * FROM governance_plan_items"
        ).fetchone()
        assert item is not None
        assert int(item["row_version"]) == 2
        assert item["status"] == "approved"
        assert item["target_path"] == str(reviewed_target)
        assert item["reviewer"] == "alice"
        assert item["review_comment"] == "业务负责人确认归档位置"
        assert item["reviewed_at"]
        assert item["source_path"] == original["source_path"]
        assert item["source_sha256"] == original["source_sha256"]
        valid, invalid = verify_plan_review_chain(connection)
        assert valid and invalid == []

    execution = execute_plan(config, apply=False)
    assert execution.processed == 1
    assert execution.failed == 0
    assert execution.plan_id == approval.plan_id
    assert search_documents(config, "renamed")[0].target_path == str(reviewed_target)
    with connect(config.db_path) as connection:
        stored = connection.execute(
            """
            SELECT pe.plan_id, pe.plan_version, pei.plan_item_id
            FROM plan_executions pe
            JOIN plan_execution_items pei ON pei.execution_id = pe.id
            WHERE pe.id = ?
            """,
            (execution.execution_id,),
        ).fetchone()
        assert stored is not None
        assert stored["plan_id"] == approval.plan_id
        assert int(stored["plan_version"]) == approval.plan_version
        assert int(stored["plan_item_id"]) == int(original["plan_item_id"])

    stale = approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )
    assert stale.updated == 0
    assert stale.skipped == 1
    assert "其他审核更新" in stale.errors[0]
    generate_reports(config)
    assert archive_path.read_bytes() == archived_snapshot


def test_review_rejects_target_escape_and_immutable_csv_tampering(
    tmp_path: Path,
) -> None:
    config = analyzed_workspace(tmp_path)
    plan_path = config.output_reports_dir / "migration_plan.csv"
    rewrite_plan(
        plan_path,
        status="approved",
        target_path=str(tmp_path / "outside.txt"),
    )
    escaped = approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )
    assert escaped.updated == 0
    assert escaped.skipped == 1
    assert "越过正式库边界" in escaped.errors[0]

    generate_reports(config)
    rows = read_plan_rows(plan_path)
    rows[0]["source_sha256"] = "0" * 64
    write_plan_rows(plan_path, rows)
    tampered = approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )
    assert tampered.updated == 0
    assert tampered.skipped == 1
    assert "不可修改 source_sha256" in tampered.errors[0]


def test_execute_rejects_materialized_review_rollback_attack(
    tmp_path: Path,
) -> None:
    config = analyzed_workspace(tmp_path)
    plan_path = config.output_reports_dir / "migration_plan.csv"
    rewrite_plan(plan_path, status="approved", review_comment="approve")
    approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )

    generate_reports(config)
    rewrite_plan(plan_path, status="rejected", review_comment="reject")
    approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )

    with connect(config.db_path) as connection:
        old_event = connection.execute(
            "SELECT * FROM plan_review_events ORDER BY id LIMIT 1"
        ).fetchone()
        assert old_event is not None
        connection.execute(
            """
            UPDATE governance_plan_items
            SET status = ?, target_path = ?, row_version = ?, reviewer = ?,
                review_comment = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (
                old_event["new_status"],
                old_event["new_target_path"],
                old_event["row_version"],
                old_event["reviewer"],
                old_event["comment"],
                old_event["reviewed_at"],
                old_event["plan_item_id"],
            ),
        )
        chain_valid, invalid = verify_plan_review_chain(connection)

    assert not chain_valid
    assert -int(old_event["plan_item_id"]) in invalid

    with pytest.raises(PermissionError, match="审核事件链"):
        execute_plan(config, apply=False)


def test_integrity_chains_survive_enabling_hmac_on_existing_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY", raising=False)
    config = analyzed_workspace(tmp_path)
    plan_path = config.output_reports_dir / "migration_plan.csv"
    rewrite_plan(plan_path, status="approved", review_comment="unsigned review")
    approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )

    monkeypatch.setenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY", "persistent-test-key")
    generate_reports(config)
    rewrite_plan(plan_path, status="rejected", review_comment="signed review")
    approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="alice",
    )

    with connect(config.db_path) as connection:
        audit_valid, invalid_audits = verify_audit_chain(connection)
        review_valid, invalid_reviews = verify_plan_review_chain(connection)
        audit_versions = {
            int(row[0])
            for row in connection.execute(
                "SELECT DISTINCT integrity_version FROM audit_logs"
            )
        }
        review_versions = {
            int(row[0])
            for row in connection.execute(
                "SELECT DISTINCT integrity_version FROM plan_review_events"
            )
        }

    assert audit_valid and invalid_audits == []
    assert review_valid and invalid_reviews == []
    assert audit_versions == {1, 2}
    assert review_versions == {1, 2}

    monkeypatch.delenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY")
    with connect(config.db_path) as connection:
        audit_valid_without_key, _ = verify_audit_chain(connection)
        review_valid_without_key, _ = verify_plan_review_chain(connection)
    assert not audit_valid_without_key
    assert not review_valid_without_key


def analyzed_workspace(tmp_path: Path) -> NasConfig:
    config = NasConfig.from_workspace(tmp_path)
    source = config.raw_import_path / "sales" / "contract.txt"
    source.parent.mkdir(parents=True)
    source.write_text("重点客户合同金额一百万元", encoding="utf-8")
    analyze_workspace(config)
    return config


def read_plan_rows(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def write_plan_rows(path: Path, rows: list[dict[str, str]]) -> None:
    assert rows
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def rewrite_plan(path: Path, **values: str) -> None:
    rows = read_plan_rows(path)
    for row in rows:
        row.update(values)
    write_plan_rows(path, rows)
