import mimetypes
import pwd
import sqlite3
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from nas_governance.nas.config import (
    NasConfig,
    is_legacy_office_extension,
    is_parseable_extension,
)
from nas_governance.nas.db import (
    complete_scan_run,
    connect,
    create_scan_run,
    log_audit,
    record_scan_error,
)
from nas_governance.nas.locking import workspace_lock

SCAN_BATCH_SIZE = 500


class UnsafeFilesystemEntryError(OSError):
    """Base error for filesystem entries a read-only scan must not traverse."""


class SymlinkSkippedError(UnsafeFilesystemEntryError):
    pass


class FilesystemCycleError(UnsafeFilesystemEntryError):
    pass


class PathBoundaryError(UnsafeFilesystemEntryError):
    pass


class UnsupportedFilesystemEntryError(UnsafeFilesystemEntryError):
    pass


@dataclass(frozen=True)
class ScanSummary:
    scan_run_id: int
    files_scanned: int
    errors: int


@dataclass(frozen=True)
class _PendingError:
    path: str
    phase: str
    error: BaseException


def scan_workspace(config: NasConfig) -> ScanSummary:
    config.ensure_output_dirs()
    raw_import_path = _validate_scan_root(config.raw_import_path)

    # This guard is deliberately re-entrant so analyze_workspace can later
    # hold the same lock across all phases without disabling scan safety.
    with workspace_lock(config.workspace, operation="scan"):
        return _scan_workspace_locked(config, raw_import_path)


def _scan_workspace_locked(
    config: NasConfig,
    raw_import_path: Path,
) -> ScanSummary:
    with connect(config.db_path) as connection:
        scan_run_id = create_scan_run(
            connection=connection,
            workspace=config.workspace,
            raw_import_path=raw_import_path,
            command="scan",
        )
        files_scanned = 0
        errors = 0
        batch_events = 0
        pending_errors: list[_PendingError] = []

        try:
            for path, scan_error in iter_raw_files(raw_import_path):
                if scan_error is not None:
                    errors += 1
                    detail = _PendingError(
                        path=_display_path(path, raw_import_path),
                        phase="walk",
                        error=scan_error,
                    )
                    _insert_error(connection, scan_run_id, detail)
                    pending_errors.append(detail)
                else:
                    try:
                        insert_file_record(
                            connection=connection,
                            scan_run_id=scan_run_id,
                            raw_import_path=raw_import_path,
                            path=path,
                        )
                        files_scanned += 1
                    except Exception as exc:
                        errors += 1
                        detail = _PendingError(
                            path=_display_path(path, raw_import_path),
                            phase="metadata",
                            error=exc,
                        )
                        _insert_error(connection, scan_run_id, detail)
                        pending_errors.append(detail)

                batch_events += 1
                if batch_events >= SCAN_BATCH_SIZE:
                    connection.commit()
                    batch_events = 0
                    pending_errors.clear()

            connection.commit()
            pending_errors.clear()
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
        except BaseException as exc:
            # Roll back only the unfinished batch, retain earlier batches, and
            # replay that batch's structured errors before marking the run failed.
            connection.rollback()
            for detail in pending_errors:
                _insert_error(connection, scan_run_id, detail)
            interruption = _PendingError(
                path=".",
                phase="interrupted",
                error=exc,
            )
            _insert_error(connection, scan_run_id, interruption)
            persisted_files = _count_rows_for_scan(
                connection,
                table="files",
                scan_run_id=scan_run_id,
            )
            persisted_errors = _count_rows_for_scan(
                connection,
                table="scan_errors",
                scan_run_id=scan_run_id,
            )
            complete_scan_run(
                connection=connection,
                scan_run_id=scan_run_id,
                status="failed",
                files_scanned=persisted_files,
                errors=persisted_errors,
            )
            log_audit(
                connection=connection,
                command="scan",
                args={"workspace": str(config.workspace)},
                status="failed",
                processed_count=persisted_files,
                failed_count=persisted_errors,
                message=f"NAS 原始资料扫描中断: {type(exc).__name__}: {exc}",
            )
            raise

    return ScanSummary(
        scan_run_id=scan_run_id,
        files_scanned=files_scanned,
        errors=errors,
    )


def iter_raw_files(
    root: Path,
) -> Iterator[tuple[Path, OSError | None]]:
    """Yield regular files without following symlinks or revisiting directories."""
    root = root.absolute()
    stack = [root]
    visited_directories: set[tuple[int, int]] = set()

    while stack:
        current = stack.pop()
        try:
            current_stat = current.lstat()
            if stat.S_ISLNK(current_stat.st_mode):
                raise SymlinkSkippedError(
                    f"跳过目录符号链接: {current}"
                )
            _ensure_inside_root(root, current)
            if not stat.S_ISDIR(current_stat.st_mode):
                raise UnsupportedFilesystemEntryError(
                    f"扫描路径不再是目录: {current}"
                )
            inode_key = (current_stat.st_dev, current_stat.st_ino)
            if inode_key in visited_directories:
                raise FilesystemCycleError(
                    f"检测到重复目录 inode，已阻止循环遍历: {current}"
                )
            visited_directories.add(inode_key)
            entries = sorted(current.iterdir(), key=lambda path: path.name)
        except OSError as exc:
            yield current, exc
            continue

        directories: list[Path] = []
        for entry in entries:
            try:
                entry_stat = entry.lstat()
                if stat.S_ISLNK(entry_stat.st_mode):
                    raise SymlinkSkippedError(
                        f"跳过符号链接，不读取其目标: {entry}"
                    )
                _ensure_inside_root(root, entry)
                if stat.S_ISDIR(entry_stat.st_mode):
                    directories.append(entry)
                elif stat.S_ISREG(entry_stat.st_mode):
                    yield entry, None
                else:
                    raise UnsupportedFilesystemEntryError(
                        f"跳过非普通文件: {entry}"
                    )
            except OSError as exc:
                yield entry, exc

        stack.extend(reversed(directories))


def insert_file_record(
    connection: sqlite3.Connection,
    scan_run_id: int,
    raw_import_path: Path,
    path: Path,
) -> None:
    raw_import_path = raw_import_path.absolute()
    root_stat = raw_import_path.lstat()
    if stat.S_ISLNK(root_stat.st_mode):
        raise SymlinkSkippedError(
            f"原始导入目录在扫描期间变成符号链接: {raw_import_path}"
        )
    if not stat.S_ISDIR(root_stat.st_mode):
        raise NotADirectoryError(
            f"原始导入路径在扫描期间不再是目录: {raw_import_path}"
        )
    file_stat = path.lstat()
    if stat.S_ISLNK(file_stat.st_mode):
        raise SymlinkSkippedError(f"文件在记录元数据前变成符号链接: {path}")
    if not stat.S_ISREG(file_stat.st_mode):
        raise UnsupportedFilesystemEntryError(f"路径不是普通文件: {path}")
    _ensure_inside_root(raw_import_path, path)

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


def _validate_scan_root(root: Path) -> Path:
    try:
        root_stat = root.lstat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"原始导入目录不存在: {root}") from exc
    if stat.S_ISLNK(root_stat.st_mode):
        raise SymlinkSkippedError(f"原始导入目录不能是符号链接: {root}")
    if not stat.S_ISDIR(root_stat.st_mode):
        raise NotADirectoryError(f"原始导入路径不是目录: {root}")
    return root.resolve(strict=True)


def _ensure_inside_root(root: Path, candidate: Path) -> None:
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise PathBoundaryError(f"无法安全解析扫描路径: {candidate}") from exc
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PathBoundaryError(
            f"扫描路径越过原始导入目录边界: {candidate} -> {resolved}"
        ) from exc


def _display_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _insert_error(
    connection: sqlite3.Connection,
    scan_run_id: int,
    detail: _PendingError,
) -> None:
    record_scan_error(
        connection=connection,
        scan_run_id=scan_run_id,
        path=detail.path,
        phase=detail.phase,
        error=detail.error,
    )


def _count_rows_for_scan(
    connection: sqlite3.Connection,
    *,
    table: str,
    scan_run_id: int,
) -> int:
    if table not in {"files", "scan_errors"}:
        raise ValueError(f"不支持的扫描计数表: {table}")
    row = connection.execute(
        f"SELECT COUNT(*) FROM {table} WHERE scan_run_id = ?",
        (scan_run_id,),
    ).fetchone()
    assert row is not None
    return int(row[0])
