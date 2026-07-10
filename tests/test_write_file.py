from pathlib import Path

from mcc.tools.write_file import write_file


def test_write_file_creates_new_file(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    result = write_file(
        path="hello.txt",
        content="hello\n",
    )

    target = tmp_path / "hello.txt"

    assert target.exists()
    assert target.read_text(encoding="utf-8") == "hello\n"

    assert result.path == "hello.txt"
    assert result.created is True
    assert result.characters_written == 6