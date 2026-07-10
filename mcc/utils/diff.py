from difflib import unified_diff

from mcc.utils.paths import resolve_workspace_path


def build_file_diff(path: str, new_content: str) -> str:
    """Build a unified diff without changing the file."""
    target = resolve_workspace_path(path)

    if target.exists():
        if not target.is_file():
            raise ValueError(f"目标路径不是文件: {path}")

        old_content = target.read_text(encoding="utf-8")
    else:
        old_content = ""

    diff_lines = unified_diff(
        old_content.splitlines(keepends=True),
        new_content.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
    )

    diff_text = "".join(diff_lines)

    return diff_text or "文件内容没有变化。"