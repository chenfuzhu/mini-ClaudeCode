from pathlib import Path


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


def list_files(root: str = ".", max_depth: int = 3) -> list[str]:
    root_path = Path(root)

    if not root_path.exists():
        raise FileNotFoundError(f"目录不存在: {root}")

    if not root_path.is_dir():
        raise ValueError(f"这不是一个目录: {root}")

    results: list[str] = []

    for path in root_path.rglob("*"):
        relative_path = path.relative_to(root_path)

        if _should_ignore(relative_path):
            continue

        if len(relative_path.parts) > max_depth:
            continue

        if path.is_file():
            results.append(str(relative_path))

    return sorted(results)


def _should_ignore(path: Path) -> bool:
    return any(part in DEFAULT_IGNORE_DIRS for part in path.parts)