import csv
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, log_audit, verify_audit_chain
from nas_governance.nas.fingerprint import fingerprint_scan
from nas_governance.nas.governance import approve_plan_from_csv, execute_plan
from nas_governance.nas.pipeline import analyze_workspace
from nas_governance.nas.quality import evaluate_quality_gate, write_quality_reports
from nas_governance.nas.search import search_documents


def approve_all(path: Path) -> None:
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


def test_quality_gate_blocks_apply_after_fingerprint_failure(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    source = config.raw_import_path / "sales" / "contract.txt"
    source.parent.mkdir(parents=True)
    source.write_text("客户 合同 金额 100", encoding="utf-8")
    summary = analyze_workspace(config)
    assert summary.quality_gate.passed

    approve_all(config.output_reports_dir / "migration_plan.csv")
    approve_plan_from_csv(config, "03_proposals/migration_plan.csv")

    with connect(config.db_path) as connection:
        connection.execute(
            "UPDATE file_hashes SET status = 'error', error = 'simulated'"
        )
        result = evaluate_quality_gate(
            connection,
            config,
            summary.scan.scan_run_id,
        )
        paths = write_quality_reports(connection, config, result)

    assert not result.passed
    assert any(path.name == "stage_failures.csv" for path in paths)
    with pytest.raises(PermissionError, match="质量门禁"):
        execute_plan(config, apply=True)


def test_apply_recomputes_stale_quality_gate_and_audits_block(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    source = config.raw_import_path / "report.txt"
    source.parent.mkdir(parents=True)
    source.write_text("治理报告", encoding="utf-8")
    summary = analyze_workspace(config)
    approve_all(config.output_reports_dir / "migration_plan.csv")
    approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
        reviewer="quality-reviewer",
    )

    with patch(
        "nas_governance.nas.fingerprint.sha256_file_under",
        side_effect=OSError("simulated NAS read failure"),
    ):
        fingerprint_scan(config, summary.scan.scan_run_id)

    with pytest.raises(PermissionError, match="质量门禁"):
        execute_plan(config, apply=True)

    with connect(config.db_path) as connection:
        latest = connection.execute(
            """
            SELECT command, status
            FROM audit_logs
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()
    assert latest is not None
    assert (latest["command"], latest["status"]) == ("execute-plan", "blocked")


def test_audit_chain_detects_database_tampering(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    source = config.raw_import_path / "report.txt"
    source.parent.mkdir(parents=True)
    source.write_text("审计 报告", encoding="utf-8")
    analyze_workspace(config)

    with connect(config.db_path) as connection:
        valid, invalid = verify_audit_chain(connection)
        assert valid and invalid == []
        row = connection.execute(
            "SELECT id FROM audit_logs WHERE entry_hash != '' ORDER BY id LIMIT 1"
        ).fetchone()
        assert row is not None
        connection.execute(
            "UPDATE audit_logs SET message = 'tampered' WHERE id = ?",
            (int(row["id"]),),
        )
        connection.commit()
        valid, invalid = verify_audit_chain(connection)

    assert not valid
    assert int(row["id"]) in invalid


def test_concurrent_audit_appends_do_not_fork_chain(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    with connect(config.db_path):
        pass

    def append(index: int) -> None:
        with connect(config.db_path) as connection:
            log_audit(
                connection,
                command="concurrent-test",
                args={"index": index},
                status="success",
                processed_count=1,
                failed_count=0,
                message="concurrent append",
            )

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(append, range(12)))

    with connect(config.db_path) as connection:
        valid, invalid = verify_audit_chain(connection)
        count = connection.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    assert valid and invalid == []
    assert count == 12


def test_fts_search_hides_restricted_documents_by_default(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    (raw / "contract.txt").write_text("客户 合同 报告", encoding="utf-8")
    (raw / "identity.txt").write_text("身份证 敏感 档案", encoding="utf-8")
    analyze_workspace(config)

    assert search_documents(config, "身份证") == []
    restricted = search_documents(
        config,
        "身份证",
        include_restricted=True,
    )
    assert [result.relative_path for result in restricted] == ["identity.txt"]
    assert search_documents(config, "合同")[0].relative_path == "contract.txt"


def test_fts_search_matches_unspaced_chinese_without_single_character_noise(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    (raw / "contract.txt").write_text(
        "重点客户合同金额一百万元",
        encoding="utf-8",
    )
    (raw / "coworkers.txt").write_text(
        "跨部门合作安排同事参加培训",
        encoding="utf-8",
    )
    analyze_workspace(config)

    results = search_documents(config, "合同")

    assert [result.relative_path for result in results] == ["contract.txt"]


def test_suspected_duplicates_support_unspaced_chinese_content(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    common = "这是重点客户年度合同执行情况以及付款交付验收安排的完整说明"
    (raw / "alpha.txt").write_text(common + "甲", encoding="utf-8")
    (raw / "unrelated-name.txt").write_text(common + "乙", encoding="utf-8")

    summary = analyze_workspace(config)

    assert summary.duplicates.exact_groups == 0
    assert summary.duplicates.suspected_groups >= 1


def test_synthetic_inventory_and_fts_performance(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    for index in range(1_000):
        (raw / f"report-{index}.txt").write_text(
            f"性能测试文档 唯一编号 {index}",
            encoding="utf-8",
        )

    started = time.monotonic()
    summary = analyze_workspace(config)
    elapsed = time.monotonic() - started

    assert summary.scan.files_scanned == 1_000
    assert summary.quality_gate.passed
    assert search_documents(config, "唯一编号", limit=5)
    assert elapsed < 15.0
