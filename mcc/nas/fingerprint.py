import hashlib
from dataclasses import dataclass
from pathlib import Path

from mcc.nas.config import NasConfig
from mcc.nas.db import connect, fetch_files, latest_scan_run_id, log_audit, utc_now


@dataclass(frozen=True)
class FingerprintSummary:
    scan_run_id: int
    processed: int
    errors: int


def fingerprint_scan(
    config: NasConfig,
    scan_run_id: int | None = None,
) -> FingerprintSummary:
    config.ensure_output_dirs()
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        files = fetch_files(connection, resolved_scan_run_id)
        processed = 0
        errors = 0

        for file_row in files:
            file_path = config.raw_import_path / str(file_row["relative_path"])
            try:
                digest = sha256_file(file_path)
                status = "success"
                error = None
                processed += 1
            except Exception as exc:
                digest = None
                status = "error"
                error = str(exc)
                errors += 1

            connection.execute(
                """
                INSERT INTO file_hashes (
                    file_id,
                    algorithm,
                    hexdigest,
                    status,
                    error,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id, algorithm) DO UPDATE SET
                    hexdigest = excluded.hexdigest,
                    status = excluded.status,
                    error = excluded.error,
                    created_at = excluded.created_at
                """,
                (
                    int(file_row["id"]),
                    "sha256",
                    digest,
                    status,
                    error,
                    utc_now(),
                ),
            )

        connection.commit()
        status = "success" if errors == 0 else "partial"
        log_audit(
            connection=connection,
            command="fingerprint",
            args={
                "workspace": str(config.workspace),
                "scan_run_id": resolved_scan_run_id,
            },
            status=status,
            processed_count=processed,
            failed_count=errors,
            message="完成文件 SHA-256 指纹计算。",
        )

    return FingerprintSummary(
        scan_run_id=resolved_scan_run_id,
        processed=processed,
        errors=errors,
    )


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()

