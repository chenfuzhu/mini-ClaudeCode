import zipfile
from pathlib import Path

import pytest

from mcc.nas.llm_planner import build_llm_context, classification_from_payload
from mcc.nas.text_extract import extract_docx_text
from mcc.runtime.permissions import PermissionDecision, PermissionPolicy
from mcc.tools.list_files import list_files
from mcc.tools.read_file import read_file
from mcc.tools.registry import create_default_registry


def test_read_and_list_are_confined_to_workspace(
    tmp_path: Path,
    monkeypatch,
) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside.txt"
    workspace.mkdir()
    outside.write_text("secret", encoding="utf-8")
    monkeypatch.chdir(workspace)

    with pytest.raises(PermissionError):
        read_file(outside)
    with pytest.raises(PermissionError):
        list_files(str(tmp_path))

    policy = PermissionPolicy()
    assert policy.evaluate("read_file", {"path": str(outside)}) == (
        PermissionDecision.DENY
    )


def test_list_files_prunes_symlink_directories(
    tmp_path: Path,
    monkeypatch,
) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    (workspace / "outside-link").symlink_to(outside, target_is_directory=True)
    (workspace / "visible.txt").write_text("ok", encoding="utf-8")
    monkeypatch.chdir(workspace)

    assert list_files(".") == ["visible.txt"]


def test_model_registry_excludes_shell_by_default() -> None:
    registry = create_default_registry()

    assert "shell" not in {tool.name for tool in registry.list_tools()}
    assert "shell" in {
        tool.name
        for tool in create_default_registry(include_shell=True).list_tools()
    }


def test_llm_context_redacts_identifiers_and_marks_restricted() -> None:
    file_row = {
        "relative_path": "HR/13800138000.txt",
        "name": "13800138000.txt",
        "stem": "13800138000",
        "suffix": ".txt",
        "size_bytes": 12,
        "mtime_iso": "2026-01-01T00:00:00+00:00",
        "mime_type": "text/plain",
        "is_parseable": 1,
        "parser_status": "success",
    }

    context = build_llm_context(
        file_row,
        {"summary": "联系 test@example.com", "keywords": "身份证", "char_count": 20},
        None,
    )

    assert "13800138000" not in str(context)
    assert "test@example.com" not in str(context)
    assert context["sensitivity_level"] == "restricted"
    assert context["redaction_count"] >= 3


def test_llm_output_uses_controlled_type_and_strict_boolean() -> None:
    classification = classification_from_payload({
        "doc_type": "../../unsafe",
        "needs_review": "false",
        "confidence": 0.9,
        "document_date": "2026-99-99",
    })

    assert classification.doc_type == "general"
    assert classification.needs_review is True
    assert classification.document_date is None


def test_office_extractor_rejects_suspicious_compression_ratio(
    tmp_path: Path,
) -> None:
    path = tmp_path / "bomb.docx"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", b"A" * 1_000_000)

    with pytest.raises(ValueError, match="压缩比"):
        extract_docx_text(path)
