from pathlib import Path

def read_file(path: Path) -> str:
    file_path = Path(path)

    if not file_path.exists():
        raise FileNotFoundError(f"{file_path} ：文件不存在")

    if not file_path.is_file():
        raise IsADirectoryError(f"{file_path} ：这不是一个文件")

    return file_path.read_text(encoding="utf-8")
