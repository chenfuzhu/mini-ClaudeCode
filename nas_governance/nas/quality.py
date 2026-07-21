import csv
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from nas_governance.nas.config import NasConfig
from nas_governance.nas.security import ensure_private_file, sanitize_csv_cell


@dataclass(frozen=True)
class QualityCheck:
    name: str
    passed: bool
    observed: float
    threshold: float
    message: str


@dataclass(frozen=True)
class QualityGateResult:
    scan_run_id: int
    passed: bool
    checks: tuple[QualityCheck, ...]

    @property
    def failure_messages(self) -> list[str]:
        return [check.message for check in self.checks if not check.passed]


def evaluate_quality_gate(
    connection,
    config: NasConfig,
    scan_run_id: int,
) -> QualityGateResult:
    scan = connection.execute(
        """
        SELECT status, files_scanned, errors
        FROM scan_runs
        WHERE id = ?
        """,
        (scan_run_id,),
    ).fetchone()
    if scan is None:
        raise RuntimeError(f"扫描记录不存在: {scan_run_id}")

    file_count = scalar_int(
        connection,
        "SELECT COUNT(*) FROM files WHERE scan_run_id = ?",
        (scan_run_id,),
    )
    scan_errors = int(scan["errors"] or 0)
    scan_total = max(file_count + scan_errors, 1)
    scan_error_rate = scan_errors / scan_total

    hash_success = scalar_int(
        connection,
        """
        SELECT COUNT(*)
        FROM file_hashes fh
        JOIN files f ON f.id = fh.file_id
        WHERE f.scan_run_id = ?
          AND fh.algorithm = 'sha256'
          AND fh.status = 'success'
          AND fh.hexdigest IS NOT NULL
        """,
        (scan_run_id,),
    )
    fingerprint_error_rate = (
        max(file_count - hash_success, 0) / file_count
        if file_count
        else 0.0
    )

    parseable_count = scalar_int(
        connection,
        "SELECT COUNT(*) FROM files WHERE scan_run_id = ? AND is_parseable = 1",
        (scan_run_id,),
    )
    extract_success = scalar_int(
        connection,
        """
        SELECT COUNT(*)
        FROM text_extracts te
        JOIN files f ON f.id = te.file_id
        WHERE f.scan_run_id = ?
          AND f.is_parseable = 1
          AND te.status = 'success'
        """,
        (scan_run_id,),
    )
    text_extract_error_rate = (
        max(parseable_count - extract_success, 0) / parseable_count
        if parseable_count
        else 0.0
    )

    checks = (
        QualityCheck(
            name="scan_completed",
            passed=str(scan["status"]) in {"success", "partial"},
            observed=1.0 if str(scan["status"]) in {"success", "partial"} else 0.0,
            threshold=1.0,
            message=f"扫描状态必须已完成，当前为 {scan['status']}。",
        ),
        QualityCheck(
            name="snapshot_complete",
            passed=file_count == int(scan["files_scanned"]),
            observed=float(file_count),
            threshold=float(int(scan["files_scanned"])),
            message=(
                f"扫描快照不一致：声明 {scan['files_scanned']} 个文件，"
                f"数据库实有 {file_count} 个。"
            ),
        ),
        QualityCheck(
            name="scan_error_rate",
            passed=scan_error_rate <= config.max_scan_error_rate,
            observed=scan_error_rate,
            threshold=config.max_scan_error_rate,
            message=(
                f"扫描错误率 {scan_error_rate:.2%} 超过阈值 "
                f"{config.max_scan_error_rate:.2%}。"
            ),
        ),
        QualityCheck(
            name="fingerprint_error_rate",
            passed=fingerprint_error_rate <= config.max_fingerprint_error_rate,
            observed=fingerprint_error_rate,
            threshold=config.max_fingerprint_error_rate,
            message=(
                f"指纹失败或缺失率 {fingerprint_error_rate:.2%} 超过阈值 "
                f"{config.max_fingerprint_error_rate:.2%}。"
            ),
        ),
        QualityCheck(
            name="text_extract_error_rate",
            passed=text_extract_error_rate <= config.max_text_extract_error_rate,
            observed=text_extract_error_rate,
            threshold=config.max_text_extract_error_rate,
            message=(
                f"可解析文档提取失败或缺失率 "
                f"{text_extract_error_rate:.2%} 超过阈值 "
                f"{config.max_text_extract_error_rate:.2%}。"
            ),
        ),
    )
    result = QualityGateResult(
        scan_run_id=scan_run_id,
        passed=all(check.passed for check in checks),
        checks=checks,
    )
    persist_quality_gate(connection, result)
    return result


def persist_quality_gate(connection, result: QualityGateResult) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS quality_gate_results (
            scan_run_id INTEGER PRIMARY KEY REFERENCES scan_runs(id)
                ON DELETE CASCADE,
            passed INTEGER NOT NULL,
            result_json TEXT NOT NULL,
            evaluated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    connection.execute(
        """
        INSERT INTO quality_gate_results (scan_run_id, passed, result_json)
        VALUES (?, ?, ?)
        ON CONFLICT(scan_run_id) DO UPDATE SET
            passed = excluded.passed,
            result_json = excluded.result_json,
            evaluated_at = CURRENT_TIMESTAMP
        """,
        (
            result.scan_run_id,
            1 if result.passed else 0,
            json.dumps(asdict(result), ensure_ascii=False, sort_keys=True),
        ),
    )
    connection.commit()


def quality_gate_passed(connection, scan_run_id: int) -> bool:
    if not table_exists(connection, "quality_gate_results"):
        return False
    row = connection.execute(
        "SELECT passed FROM quality_gate_results WHERE scan_run_id = ?",
        (scan_run_id,),
    ).fetchone()
    return bool(row and int(row["passed"]))


def write_quality_reports(
    connection,
    config: NasConfig,
    result: QualityGateResult,
) -> list[Path]:
    config.ensure_output_dirs()
    json_path = config.output_reports_dir / "quality_gate.json"
    markdown_path = config.output_reports_dir / "quality_gate.md"
    failures_path = config.output_reports_dir / "stage_failures.csv"

    json_path.write_text(
        json.dumps(asdict(result), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# 治理质量门禁",
        "",
        f"- Scan Run ID: {result.scan_run_id}",
        f"- 结果: {'PASS' if result.passed else 'BLOCKED'}",
        "",
        "## 检查项",
        "",
    ]
    for check in result.checks:
        marker = "PASS" if check.passed else "FAIL"
        lines.append(
            f"- [{marker}] {check.name}: observed={check.observed:.6f}, "
            f"threshold={check.threshold:.6f}"
        )
        if not check.passed:
            lines.append(f"  - {check.message}")
    markdown_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    failure_rows = collect_stage_failures(connection, result.scan_run_id)
    with failures_path.open("w", encoding="utf-8", newline="") as file:
        fieldnames = ["stage", "relative_path", "status", "error"]
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for row in failure_rows:
            writer.writerow({
                field: sanitize_csv_cell(row.get(field, ""))
                for field in fieldnames
            })

    for path in (json_path, markdown_path, failures_path):
        ensure_private_file(path)
    return [json_path, markdown_path, failures_path]


def collect_stage_failures(connection, scan_run_id: int) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    if table_exists(connection, "scan_errors"):
        for row in connection.execute(
            """
            SELECT path AS relative_path, error_type AS status, message AS error
            FROM scan_errors
            WHERE scan_run_id = ?
            ORDER BY path
            """,
            (scan_run_id,),
        ):
            rows.append({"stage": "scan", **dict(row)})

    for row in connection.execute(
        """
        SELECT f.relative_path, fh.status, COALESCE(fh.error, '') AS error
        FROM file_hashes fh
        JOIN files f ON f.id = fh.file_id
        WHERE f.scan_run_id = ? AND fh.status != 'success'
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ):
        rows.append({"stage": "fingerprint", **dict(row)})

    for row in connection.execute(
        """
        SELECT f.relative_path, te.status, COALESCE(te.error, '') AS error
        FROM text_extracts te
        JOIN files f ON f.id = te.file_id
        WHERE f.scan_run_id = ?
          AND f.is_parseable = 1
          AND te.status != 'success'
        ORDER BY f.relative_path
        """,
        (scan_run_id,),
    ):
        rows.append({"stage": "extract_text", **dict(row)})
    return rows


def table_exists(connection, name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def scalar_int(connection, sql: str, params: tuple) -> int:
    row = connection.execute(sql, params).fetchone()
    return int(row[0] or 0)
