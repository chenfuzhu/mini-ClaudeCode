import os
from pathlib import Path

from mcc.utils.paths import resolve_workspace_path

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "node_modules",
    "dist",
    "build",
}

MAX_LIST_ENTRIES = 10_000


def list_files(root: str = ".", max_depth: int = 3) -> list[str]:
    root_path = resolve_workspace_path(root)

    if not root_path.exists():
        raise FileNotFoundError(f"目录不存在: {root}")

    if not root_path.is_dir():
        raise ValueError(f"这不是一个目录: {root}")

    results: list[str] = []

    # os.walk lets us prune ignored/deep directories before traversing them.
    for current, dirnames, filenames in os.walk(
        root_path,
        topdown=True,
        followlinks=False,
    ):
        current_path = Path(current)
        current_relative = current_path.relative_to(root_path)
        current_depth = 0 if current_relative == Path(".") else len(current_relative.parts)

        dirnames[:] = sorted(
            dirname
            for dirname in dirnames
            if dirname not in DEFAULT_IGNORE_DIRS
            and not (current_path / dirname).is_symlink()
            and current_depth < max_depth
        )

        if current_depth >= max_depth:
            continue

        for filename in sorted(filenames):
            path = current_path / filename
            if path.is_symlink():
                continue
            relative_path = path.relative_to(root_path)
            if _should_ignore(relative_path):
                continue
            results.append(str(relative_path))
            if len(results) > MAX_LIST_ENTRIES:
                raise ValueError(
                    f"文件数量超过安全上限 {MAX_LIST_ENTRIES}，请缩小目录或深度。"
                )

    return sorted(results)


def _should_ignore(path: Path) -> bool:
    return any(part in DEFAULT_IGNORE_DIRS for part in path.parts)
