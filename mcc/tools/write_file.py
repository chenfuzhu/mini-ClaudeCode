from dataclasses import dataclass
from pathlib import Path

from mcc.utils.paths import resolve_workspace_path


@dataclass
class WriteFileResult:
    path: str
    created: bool
    characters_written: int


def write_file(path: str, content: str) -> WriteFileResult:
    """Write UTF-8 text content into a workspace file."""
    target = resolve_workspace_path(path)

    if target.exists() and not target.is_file():
        raise ValueError(f"目标路径不是文件: {path}")

    created = not target.exists()

    target.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    characters_written = target.write_text(
        content,
        encoding="utf-8",
    )

    workspace = Path.cwd().resolve()
    relative_path = target.relative_to(workspace)

    return WriteFileResult(
        path=str(relative_path),
        created=created,
        characters_written=characters_written,
    )