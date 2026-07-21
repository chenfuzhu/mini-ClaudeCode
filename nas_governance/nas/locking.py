import fcntl
import json
import os
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
from pathlib import Path
from typing import IO, Any, Callable, Iterator, TypeVar, cast

from nas_governance.nas.db import utc_now


class WorkspaceLockError(RuntimeError):
    """Raised when another NAS operation already owns the workspace lock."""


@dataclass
class _LockState:
    thread_lock: threading.RLock = field(default_factory=threading.RLock)
    depth: int = 0
    handle: IO[str] | None = None


_STATES_GUARD = threading.Lock()
_STATES: dict[Path, _LockState] = {}
F = TypeVar("F", bound=Callable[..., Any])


def workspace_lock_path(workspace: str | Path) -> Path:
    resolved_workspace = Path(workspace).expanduser().resolve()
    return resolved_workspace / "01_inventory" / ".workspace.lock"


def workspace_locked(operation: str) -> Callable[[F], F]:
    """Serialize a function whose first argument exposes ``workspace``."""
    def decorator(func: F) -> F:
        @wraps(func)
        def wrapped(config, *args, **kwargs):
            with workspace_lock(config.workspace, operation=operation):
                return func(config, *args, **kwargs)

        return cast(F, wrapped)

    return decorator


@contextmanager
def workspace_lock(
    workspace: str | Path,
    *,
    operation: str,
    blocking: bool = False,
) -> Iterator[Path]:
    """Hold a process- and thread-safe exclusive lock for one workspace.

    The lock is re-entrant in the owning thread, so a pipeline can wrap its
    complete lifecycle while individual phases retain their own safety guard.
    """
    lock_path = workspace_lock_path(workspace)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    _validate_lock_directory(lock_path)
    state = _state_for(lock_path)

    acquired = state.thread_lock.acquire(blocking=blocking)
    if not acquired:
        raise WorkspaceLockError(_lock_error_message(lock_path))

    try:
        if state.depth == 0:
            handle = _acquire_file_lock(
                lock_path,
                operation=operation,
                blocking=blocking,
            )
            state.handle = handle
        state.depth += 1
        try:
            yield lock_path
        finally:
            state.depth -= 1
            if state.depth == 0:
                assert state.handle is not None
                _release_file_lock(state.handle)
                state.handle = None
    finally:
        state.thread_lock.release()


def _state_for(lock_path: Path) -> _LockState:
    with _STATES_GUARD:
        return _STATES.setdefault(lock_path, _LockState())


def _acquire_file_lock(
    lock_path: Path,
    *,
    operation: str,
    blocking: bool,
) -> IO[str]:
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    directory_flags |= getattr(os, "O_CLOEXEC", 0)
    directory_flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        directory_descriptor = os.open(lock_path.parent, directory_flags)
    except OSError as exc:
        raise WorkspaceLockError(
            f"无法安全打开 NAS 工作区锁目录: {lock_path.parent}: {exc}"
        ) from exc
    try:
        descriptor = os.open(
            lock_path.name,
            flags,
            0o600,
            dir_fd=directory_descriptor,
        )
    except OSError as exc:
        raise WorkspaceLockError(
            f"无法安全打开 NAS 工作区锁文件: {lock_path}: {exc}"
        ) from exc
    finally:
        os.close(directory_descriptor)
    descriptor_stat = os.fstat(descriptor)
    if not stat.S_ISREG(descriptor_stat.st_mode):
        os.close(descriptor)
        raise WorkspaceLockError(
            f"NAS 工作区锁文件不是普通文件: {lock_path}"
        )
    os.fchmod(descriptor, 0o600)
    handle = os.fdopen(descriptor, "r+", encoding="utf-8")
    flags = fcntl.LOCK_EX
    if not blocking:
        flags |= fcntl.LOCK_NB
    try:
        fcntl.flock(handle.fileno(), flags)
    except BlockingIOError as exc:
        handle.close()
        raise WorkspaceLockError(_lock_error_message(lock_path)) from exc
    except BaseException:
        handle.close()
        raise

    metadata = {
        "pid": os.getpid(),
        "operation": operation,
        "acquired_at": utc_now(),
    }
    handle.seek(0)
    handle.truncate()
    json.dump(metadata, handle, ensure_ascii=False, sort_keys=True)
    handle.flush()
    os.fsync(handle.fileno())
    return handle


def _release_file_lock(handle: IO[str]) -> None:
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    finally:
        handle.close()


def _lock_error_message(lock_path: Path) -> str:
    owner = ""
    try:
        owner = lock_path.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    suffix = f" 当前持有者: {owner}" if owner else ""
    return f"NAS 工作区已有任务运行，无法取得排他锁: {lock_path}.{suffix}"


def _validate_lock_directory(lock_path: Path) -> None:
    workspace = lock_path.parent.parent.resolve(strict=True)
    try:
        parent_stat = lock_path.parent.lstat()
    except OSError as exc:
        raise WorkspaceLockError(
            f"无法检查 NAS 工作区锁目录: {lock_path.parent}: {exc}"
        ) from exc
    if stat.S_ISLNK(parent_stat.st_mode):
        raise WorkspaceLockError(
            f"NAS 工作区锁目录不能是符号链接: {lock_path.parent}"
        )
    try:
        lock_path.parent.resolve(strict=True).relative_to(workspace)
    except ValueError as exc:
        raise WorkspaceLockError(
            f"NAS 工作区锁目录越过工作区边界: {lock_path.parent}"
        ) from exc
