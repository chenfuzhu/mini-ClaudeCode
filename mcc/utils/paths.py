from pathlib import Path


def resolve_workspace_path(path: str) -> Path:
    """Resolve a path and ensure it stays inside the current workspace."""
    workspace = Path.cwd().resolve()
    input_path = Path(path).expanduser()

    if input_path.is_absolute():
        target = input_path.resolve()
    else:
        target = (workspace / input_path).resolve()

    try:
        target.relative_to(workspace)
    except ValueError as exc:
        raise PermissionError(
            f"不允许访问当前项目之外的路径: {path}"
        ) from exc

    return target