import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO


@contextmanager
def open_regular_file_under(
    root: Path,
    relative_path: str | Path,
) -> Iterator[BinaryIO]:
    """Open a regular file through no-follow directory descriptors.

    Each component is opened relative to its already-open parent. This prevents
    a concurrent parent-directory symlink swap from redirecting the read.
    """
    root = root.expanduser()
    root_lstat = root.lstat()
    if stat.S_ISLNK(root_lstat.st_mode):
        raise PermissionError(f"读取根目录不能是符号链接: {root}")
    if not stat.S_ISDIR(root_lstat.st_mode):
        raise NotADirectoryError(f"读取根路径不是目录: {root}")

    relative = Path(relative_path)
    if relative.is_absolute():
        raise PermissionError(f"只允许相对于读取根目录的路径: {relative}")
    parts = relative.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise PermissionError(f"相对路径包含不安全组件: {relative}")

    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    directory_fds: list[int] = []
    file_descriptor: int | None = None
    try:
        root_fd = os.open(root, directory_flags)
        opened_root_stat = os.fstat(root_fd)
        if not stat.S_ISDIR(opened_root_stat.st_mode):
            raise NotADirectoryError(f"读取根路径不是目录: {root}")
        directory_fds.append(root_fd)
        current_fd = root_fd
        for part in parts[:-1]:
            current_fd = os.open(part, directory_flags, dir_fd=current_fd)
            directory_fds.append(current_fd)

        file_descriptor = os.open(parts[-1], file_flags, dir_fd=current_fd)
        file_stat = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise OSError(f"拒绝读取非普通文件: {relative}")
        with os.fdopen(file_descriptor, "rb", closefd=True) as file:
            file_descriptor = None
            yield file
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)
        for descriptor in reversed(directory_fds):
            os.close(descriptor)


@contextmanager
def open_regular_file(path: Path) -> Iterator[BinaryIO]:
    resolved_parent = path.expanduser().parent.resolve(strict=True)
    with open_regular_file_under(resolved_parent, path.name) as file:
        yield file
