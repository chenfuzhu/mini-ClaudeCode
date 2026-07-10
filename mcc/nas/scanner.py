import mimetypes
import pwd
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from mcc.nas.config import (
    NasConfig,
    is_legacy_office_extension,
    is_parseable_extension,
)
from mcc.nas.db import (
    complete_scan_run,
    connect,
    create_scan_run,
    log_audit,
)


@dataclass(frozen=True)
class ScanSummary:
    scan_run_id: int
    files_scanned: int
    errors: int


def scan_workspace(config: NasConfig) -> ScanSummary:
    config.ensure_output_dirs()
    if not config.raw_import_path.exists():
        raise FileNotFoundError(
            f"原始导入目录不存在: {config.raw_import_path}"
        )
    if not config.raw_import_path.is_dir():
        raise NotADirectoryError(
            f"原始导入路径不是目录: {config.raw_import_path}"
        )

    with connect(config.db_path) as connection:
        scan_run_id = create_scan_run(
            connection=connection,
            workspace=config.workspace,
            raw_import_path=config.raw_import_path,
            command="scan",
        )
        files_scanned = 0
        errors = 0

        for path, scan_error in iter_raw_files(config.raw_import_path):
            if scan_error is not None:
                errors += 1
                continue
            try:
                insert_file_record(
                    connection=connection,
                    scan_run_id=scan_run_id,
                    raw_import_path=config.raw_import_path,
                    path=path,
                )
                files_scanned += 1
            except Exception:
                errors += 1

        status = "success" if errors == 0 else "partial"
        complete_scan_run(
            connection=connection,
            scan_run_id=scan_run_id,
            status=status,
            files_scanned=files_scanned,
            errors=errors,
        )
        log_audit(
            connection=connection,
            command="scan",
            args={"workspace": str(config.workspace)},
            status=status,
            processed_count=files_scanned,
            failed_count=errors,
            message="完成 NAS 原始资料扫描。",
        )

    return ScanSummary(
        scan_run_id=scan_run_id,
        files_scanned=files_scanned,
        errors=errors,
    )


def iter_raw_files(root: Path):
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda path: path.name)
        except OSError as exc:
            yield current, exc
            continue

        directories: list[Path] = []
        for entry in entries:
            try:
                if entry.is_dir():
                    directories.append(entry)
                elif entry.is_file():
                    yield entry, None
            except OSError as exc:
                yield entry, exc

        stack.extend(reversed(directories))


def insert_file_record(
    connection,
    scan_run_id: int,
    raw_import_path: Path,
    path: Path,
) -> None:
    file_stat = path.stat()
    suffix = path.suffix.lower()
    mime_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    is_parseable = is_parseable_extension(suffix)

    if is_parseable:
        parser_status = "pending"
    elif is_legacy_office_extension(suffix):
        parser_status = "unsupported_legacy_office"
    else:
        parser_status = "metadata_only"

    try:
        owner = pwd.getpwuid(file_stat.st_uid).pw_name
    except KeyError:
        owner = str(file_stat.st_uid)

    connection.execute(
        """
        INSERT INTO files (
            scan_run_id,
            relative_path,
            name,
            stem,
            suffix,
            size_bytes,
            mtime,
            mtime_iso,
            mode,
            owner,
            mime_type,
            is_parseable,
            parser_status,
            error
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_run_id,
            str(path.relative_to(raw_import_path)),
            path.name,
            path.stem,
            suffix,
            file_stat.st_size,
            file_stat.st_mtime,
            datetime.fromtimestamp(
                file_stat.st_mtime,
                tz=timezone.utc,
            ).isoformat(),
            stat.filemode(file_stat.st_mode),
            owner,
            mime_type,
            1 if is_parseable else 0,
            parser_status,
            None,
        ),
    )
    connection.commit()
