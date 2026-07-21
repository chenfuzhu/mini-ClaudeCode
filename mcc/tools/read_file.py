from pathlib import Path

from mcc.utils.paths import resolve_workspace_path

MAX_READ_BYTES = 1_000_000


def read_file(path: Path | str) -> str:
    """Read a bounded UTF-8 file from the current workspace."""
    file_path = resolve_workspace_path(str(path))

    if not file_path.exists():
        raise FileNotFoundError(f"{file_path} ：文件不存在")

    if not file_path.is_file():
        raise IsADirectoryError(f"{file_path} ：这不是一个文件")

    size = file_path.stat().st_size
    if size > MAX_READ_BYTES:
        raise ValueError(
            f"文件过大，拒绝整体读取: {size} bytes "
            f"(上限 {MAX_READ_BYTES} bytes)"
        )

    return file_path.read_text(encoding="utf-8")
