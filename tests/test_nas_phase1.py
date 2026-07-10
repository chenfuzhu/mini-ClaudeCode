import csv
import json
import sqlite3
import zipfile
from pathlib import Path

from pypdf import PdfWriter

from mcc.nas.config import NasConfig
from mcc.nas.fingerprint import sha256_file
from mcc.nas.governance import (
    approve_plan_from_csv,
    execute_plan,
    generate_rollback_plan,
)
from mcc.nas.pipeline import analyze_workspace
from mcc.nas.scanner import scan_workspace
from mcc.nas.search import search_documents
from mcc.nas.text_extract import extract_text


def test_nas_config_initializes_workspace_dirs(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)

    config.ensure_workspace_dirs()

    for dirname in (
        "00_raw_import",
        "01_inventory",
        "02_analysis",
        "03_proposals",
        "04_reviewed_plan",
        "10_managed_library",
    ):
        assert (tmp_path / dirname).is_dir()


def test_scan_records_metadata_without_modifying_raw_files(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    source = raw / "dept" / "report.txt"
    source.parent.mkdir()
    source.write_text("quarterly report\n", encoding="utf-8")
    before_hash = sha256_file(source)

    summary = scan_workspace(config)

    assert summary.files_scanned == 1
    assert summary.errors == 0
    assert sha256_file(source) == before_hash

    with sqlite3.connect(config.db_path) as connection:
        row = connection.execute(
            """
            SELECT relative_path, suffix, is_parseable, parser_status
            FROM files
            WHERE scan_run_id = ?
            """,
            (summary.scan_run_id,),
        ).fetchone()

    assert row == ("dept/report.txt", ".txt", 1, "pending")


def test_analyze_pipeline_generates_inventory_reports_and_plan(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    sales = raw / "sales"
    sales.mkdir()
    (sales / "2024 合同.txt").write_text("客户 合同 金额 100\n", encoding="utf-8")
    (sales / "2024 合同 copy.txt").write_text(
        "客户 合同 金额 100\n",
        encoding="utf-8",
    )
    (raw / "legacy.doc").write_bytes(b"legacy office binary")
    original_files = {
        path.relative_to(raw): sha256_file(path)
        for path in raw.rglob("*")
        if path.is_file()
    }

    summary = analyze_workspace(config)

    assert summary.scan.files_scanned == 3
    assert summary.fingerprint.processed == 3
    assert summary.duplicates.exact_groups >= 1
    assert summary.plan.proposals == 3

    for relative_path, digest in original_files.items():
        assert sha256_file(raw / relative_path) == digest

    expected_reports = {
        "inventory_summary.md",
        "duplicates.csv",
        "unsupported_files.csv",
        "taxonomy_proposal.md",
        "naming_rules_proposal.md",
        "migration_plan.csv",
        "analysis_summary.json",
        "governance_evaluation.md",
        "quality_signals.csv",
        "governance_metrics.json",
    }
    assert expected_reports.issubset({
        path.name
        for path in summary.report_paths
    })

    with sqlite3.connect(config.db_path) as connection:
        file_count = connection.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        proposal_count = connection.execute(
            "SELECT COUNT(*) FROM migration_proposals"
        ).fetchone()[0]
        unsupported_count = connection.execute(
            "SELECT COUNT(*) FROM files WHERE parser_status = ?",
            ("unsupported_legacy_office",),
        ).fetchone()[0]

    assert file_count == 3
    assert proposal_count == 3
    assert unsupported_count == 1

    metrics = json.loads(
        (config.output_reports_dir / "governance_metrics.json").read_text(
            encoding="utf-8",
        )
    )
    assert metrics["file_count"] == 3
    assert metrics["proposal_count"] == 3
    assert metrics["needs_review_count"] >= 1
    assert "quality_signal_counts" in metrics

    signal_rows = list(
        csv.DictReader(
            (config.output_reports_dir / "quality_signals.csv").open(
                encoding="utf-8",
                newline="",
            )
        )
    )
    assert len(signal_rows) == 3
    assert any(
        "duplicate_candidate" in row["quality_signals"]
        for row in signal_rows
    )


def test_text_extractors_support_common_document_formats(tmp_path: Path) -> None:
    txt = tmp_path / "note.txt"
    txt.write_text("hello text", encoding="utf-8")
    csv_file = tmp_path / "sheet.csv"
    csv_file.write_text("name,value\nalpha,1\n", encoding="utf-8")
    docx = tmp_path / "doc.docx"
    xlsx = tmp_path / "book.xlsx"
    pptx = tmp_path / "deck.pptx"
    pdf = tmp_path / "blank.pdf"

    make_docx(docx, "docx contract text")
    make_xlsx(xlsx, "xlsx budget text")
    make_pptx(pptx, "pptx plan text")
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with pdf.open("wb") as file:
        writer.write(file)

    assert extract_text(txt, ".txt").text == "hello text"
    assert "alpha 1" in extract_text(csv_file, ".csv").text
    assert "docx contract text" in extract_text(docx, ".docx").text
    assert "xlsx budget text" in extract_text(xlsx, ".xlsx").text
    assert "pptx plan text" in extract_text(pptx, ".pptx").text
    assert extract_text(pdf, ".pdf").status == "success"


def test_review_execute_rollback_and_search_flow(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    source = raw / "sales" / "2024合同.txt"
    source.parent.mkdir()
    source.write_text("重点客户 合同 金额 100\n", encoding="utf-8")
    source_hash = sha256_file(source)

    analyze_workspace(config)
    approve_first_migration_plan_item(
        config.output_reports_dir / "migration_plan.csv"
    )

    approvals = approve_plan_from_csv(
        config,
        "03_proposals/migration_plan.csv",
    )
    assert approvals.updated == 1

    dry_run = execute_plan(config, apply=False)
    assert dry_run.processed == 1
    assert dry_run.failed == 0
    assert not any(config.managed_library_dir.rglob("*.txt"))

    applied = execute_plan(config, apply=True)
    assert applied.processed == 1
    copied_files = list(config.managed_library_dir.rglob("*.txt"))
    assert len(copied_files) == 1
    assert sha256_file(source) == source_hash
    assert sha256_file(copied_files[0]) == source_hash

    rollback = generate_rollback_plan(config, applied.execution_id)
    assert rollback.items == 1
    assert rollback.rollback_plan_path.exists()

    results = search_documents(config, "重点客户 合同")
    assert results
    assert results[0].relative_path == "sales/2024合同.txt"


def make_docx(path: Path, text: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "word/document.xml",
            f"""
            <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
              <w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body>
            </w:document>
            """,
        )


def approve_first_migration_plan_item(path: Path) -> None:
    rows: list[dict[str, str]] = []
    with path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        fieldnames = reader.fieldnames
        assert fieldnames is not None
        for row in reader:
            row["status"] = "approved"
            rows.append(row)

    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def make_xlsx(path: Path, text: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "xl/sharedStrings.xml",
            f"""
            <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <si><t>{text}</t></si>
            </sst>
            """,
        )


def make_pptx(path: Path, text: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "ppt/slides/slide1.xml",
            f"""
            <p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                   xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
              <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
            </p:sld>
            """,
        )
