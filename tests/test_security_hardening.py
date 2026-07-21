import zipfile
from pathlib import Path

import pytest

from nas_governance.nas.llm_planner import build_llm_context, classification_from_payload
from nas_governance.nas.text_extract import extract_docx_text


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
