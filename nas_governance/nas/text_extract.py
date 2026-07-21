import csv
import json
import os
import re
import zipfile
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from typing import BinaryIO
from xml.etree import ElementTree

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, fetch_files, latest_scan_run_id, log_audit, utc_now
from nas_governance.nas.locking import workspace_locked
from nas_governance.nas.safe_io import open_regular_file, open_regular_file_under
from nas_governance.nas.security import classify_sensitivity, redact_text

MAX_EXTRACT_CHARS = 50_000
SUMMARY_CHARS = 800
MAX_INPUT_BYTES = 100 * 1024 * 1024
MAX_XML_MEMBER_BYTES = 10 * 1024 * 1024
MAX_ZIP_RELEVANT_BYTES = 50 * 1024 * 1024
MAX_ZIP_COMPRESSION_RATIO = 100
MAX_PDF_PAGES = 500

STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "this",
    "that",
    "from",
    "are",
    "was",
    "were",
    "you",
    "your",
    "公司",
    "文档",
    "资料",
    "项目",
    "版本",
}


@dataclass(frozen=True)
class TextExtractSummary:
    scan_run_id: int
    processed: int
    errors: int
    unsupported: int


@dataclass(frozen=True)
class ExtractedText:
    status: str
    text: str
    error: str | None = None


@workspace_locked("extract-text")
def extract_text_for_scan(
    config: NasConfig,
    scan_run_id: int | None = None,
) -> TextExtractSummary:
    config.ensure_output_dirs()
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        files = fetch_files(connection, resolved_scan_run_id)
        processed = 0
        errors = 0
        unsupported = 0

        for file_row in files:
            file_id = int(file_row["id"])
            suffix = str(file_row["suffix"]).lower()

            if not int(file_row["is_parseable"]):
                unsupported += 1
                extracted = ExtractedText(
                    status=str(file_row["parser_status"]),
                    text="",
                    error=None,
                )
            else:
                try:
                    with open_regular_file_under(
                        config.raw_import_path,
                        str(file_row["relative_path"]),
                    ) as file:
                        extracted = extract_text_stream(
                            file,
                            suffix,
                            os.fstat(file.fileno()).st_size,
                        )
                    if extracted.status == "success":
                        processed += 1
                    else:
                        errors += 1
                except Exception as exc:
                    extracted = ExtractedText(
                        status="error",
                        text="",
                        error=str(exc),
                    )
                    errors += 1

            text = extracted.text[:MAX_EXTRACT_CHARS]
            summary = summarize_text(text)
            keywords = ", ".join(extract_keywords(text))
            security_input = " ".join(
                [
                    str(file_row["relative_path"]),
                    str(file_row["name"]),
                    summary,
                    keywords,
                ]
            )
            redaction = redact_text(security_input)
            sensitivity = classify_sensitivity(security_input)
            connection.execute(
                """
                INSERT INTO text_extracts (
                    file_id,
                    status,
                    text,
                    summary,
                    keywords,
                    char_count,
                    error,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    status = excluded.status,
                    text = excluded.text,
                    summary = excluded.summary,
                    keywords = excluded.keywords,
                    char_count = excluded.char_count,
                    error = excluded.error,
                    created_at = excluded.created_at
                """,
                (
                    file_id,
                    extracted.status,
                    text,
                    summary,
                    keywords,
                    len(text),
                    extracted.error,
                    utc_now(),
                ),
            )
            connection.execute(
                """
                INSERT INTO document_security (
                    file_id,
                    sensitivity_level,
                    redaction_count,
                    redaction_categories_json,
                    external_llm_allowed,
                    classified_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    sensitivity_level = excluded.sensitivity_level,
                    redaction_count = excluded.redaction_count,
                    redaction_categories_json = excluded.redaction_categories_json,
                    external_llm_allowed = excluded.external_llm_allowed,
                    classified_at = excluded.classified_at
                """,
                (
                    file_id,
                    sensitivity,
                    redaction.redaction_count,
                    json.dumps(redaction.categories, ensure_ascii=False),
                    0,
                    utc_now(),
                ),
            )

        connection.commit()
        status = "success" if errors == 0 else "partial"
        log_audit(
            connection=connection,
            command="extract-text",
            args={
                "workspace": str(config.workspace),
                "scan_run_id": resolved_scan_run_id,
            },
            status=status,
            processed_count=processed,
            failed_count=errors,
            message="完成可解析文档文本提取。",
        )

    return TextExtractSummary(
        scan_run_id=resolved_scan_run_id,
        processed=processed,
        errors=errors,
        unsupported=unsupported,
    )


def extract_text(path: Path, suffix: str) -> ExtractedText:
    with open_regular_file(path) as file:
        return extract_text_stream(
            file,
            suffix,
            os.fstat(file.fileno()).st_size,
        )


def extract_text_stream(
    file: BinaryIO,
    suffix: str,
    size_bytes: int,
) -> ExtractedText:
    if size_bytes > MAX_INPUT_BYTES:
        raise ValueError(
            f"文件过大，拒绝解析: {size_bytes} bytes "
            f"(上限 {MAX_INPUT_BYTES} bytes)"
        )
    file.seek(0)

    if suffix in {".txt", ".md"}:
        return ExtractedText(
            status="success",
            text=read_text_prefix(file),
        )

    if suffix == ".csv":
        return ExtractedText(
            status="success",
            text=extract_csv_text(file),
        )

    if suffix == ".docx":
        return ExtractedText(
            status="success",
            text=extract_docx_text(file),
        )

    if suffix == ".xlsx":
        return ExtractedText(
            status="success",
            text=extract_xlsx_text(file),
        )

    if suffix == ".pptx":
        return ExtractedText(
            status="success",
            text=extract_pptx_text(file),
        )

    if suffix == ".pdf":
        return extract_pdf_text(file)

    return ExtractedText(
        status="unsupported",
        text="",
        error=f"不支持的文件类型: {suffix}",
    )


def extract_csv_text(file: BinaryIO | Path) -> str:
    if isinstance(file, Path):
        with open_regular_file(file) as opened:
            return extract_csv_text(opened)
    output = StringIO()
    file.seek(0)
    decoded = file.read(MAX_EXTRACT_CHARS * 4).decode("utf-8", errors="replace")
    reader = csv.reader(StringIO(decoded, newline=""))
    for row in reader:
        output.write(" ".join(cell.strip() for cell in row if cell.strip()))
        output.write("\n")
        if output.tell() >= MAX_EXTRACT_CHARS:
            break
    return output.getvalue()


def extract_docx_text(file: BinaryIO | Path) -> str:
    if isinstance(file, Path):
        with open_regular_file(file) as opened:
            return extract_docx_text(opened)
    file.seek(0)
    with zipfile.ZipFile(file) as archive:
        xml = read_safe_zip_member(archive, "word/document.xml")
    return xml_text(xml)


def extract_xlsx_text(file: BinaryIO | Path) -> str:
    if isinstance(file, Path):
        with open_regular_file(file) as opened:
            return extract_xlsx_text(opened)
    texts: list[str] = []
    total_bytes = 0
    file.seek(0)
    with zipfile.ZipFile(file) as archive:
        names = archive.namelist()
        for name in names:
            if name == "xl/sharedStrings.xml" or (
                name.startswith("xl/worksheets/")
                and name.endswith(".xml")
            ):
                xml = read_safe_zip_member(archive, name)
                total_bytes += len(xml)
                if total_bytes > MAX_ZIP_RELEVANT_BYTES:
                    raise ValueError("XLSX 可解析 XML 总大小超过安全上限。")
                texts.append(xml_text(xml))
                if sum(len(part) for part in texts) >= MAX_EXTRACT_CHARS:
                    break
    return "\n".join(part for part in texts if part)


def extract_pptx_text(file: BinaryIO | Path) -> str:
    if isinstance(file, Path):
        with open_regular_file(file) as opened:
            return extract_pptx_text(opened)
    texts: list[str] = []
    total_bytes = 0
    file.seek(0)
    with zipfile.ZipFile(file) as archive:
        for name in sorted(archive.namelist()):
            if name.startswith("ppt/slides/slide") and name.endswith(".xml"):
                xml = read_safe_zip_member(archive, name)
                total_bytes += len(xml)
                if total_bytes > MAX_ZIP_RELEVANT_BYTES:
                    raise ValueError("PPTX 可解析 XML 总大小超过安全上限。")
                texts.append(xml_text(xml))
                if sum(len(part) for part in texts) >= MAX_EXTRACT_CHARS:
                    break
    return "\n".join(part for part in texts if part)


def extract_pdf_text(file: BinaryIO | Path) -> ExtractedText:
    if isinstance(file, Path):
        with open_regular_file(file) as opened:
            return extract_pdf_text(opened)
    try:
        from pypdf import PdfReader
    except ImportError:
        return ExtractedText(
            status="unsupported",
            text="",
            error="缺少 pypdf 依赖，无法解析 PDF。",
        )

    file.seek(0)
    reader = PdfReader(file)
    if reader.is_encrypted:
        raise ValueError("不支持未解密的 PDF。")
    if len(reader.pages) > MAX_PDF_PAGES:
        raise ValueError(
            f"PDF 页数超过安全上限: {len(reader.pages)} > {MAX_PDF_PAGES}"
        )

    texts: list[str] = []
    extracted_chars = 0
    for page in reader.pages:
        text = page.extract_text() or ""
        texts.append(text)
        extracted_chars += len(text)
        if extracted_chars >= MAX_EXTRACT_CHARS:
            break
    return ExtractedText(
        status="success",
        text="\n".join(texts),
        error=None,
    )


def xml_text(xml: bytes) -> str:
    root = ElementTree.fromstring(xml)
    parts = [
        text.strip()
        for text in root.itertext()
        if text and text.strip()
    ]
    return "\n".join(parts)


def read_text_prefix(file: BinaryIO) -> str:
    file.seek(0)
    return file.read(MAX_EXTRACT_CHARS * 4).decode(
        "utf-8",
        errors="replace",
    )[:MAX_EXTRACT_CHARS]


def read_safe_zip_member(archive: zipfile.ZipFile, name: str) -> bytes:
    info = archive.getinfo(name)
    if info.file_size > MAX_XML_MEMBER_BYTES:
        raise ValueError(
            f"ZIP 成员解压后过大: {name} ({info.file_size} bytes)"
        )
    if info.compress_size == 0:
        ratio = float("inf") if info.file_size else 1.0
    else:
        ratio = info.file_size / info.compress_size
    if ratio > MAX_ZIP_COMPRESSION_RATIO:
        raise ValueError(
            f"ZIP 成员压缩比异常: {name} ({ratio:.1f}x)"
        )
    with archive.open(info) as member:
        data = member.read(MAX_XML_MEMBER_BYTES + 1)
    if len(data) > MAX_XML_MEMBER_BYTES:
        raise ValueError(f"ZIP 成员超过安全上限: {name}")
    return data


def summarize_text(text: str) -> str:
    normalized = normalize_whitespace(text)
    return normalized[:SUMMARY_CHARS]


def normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def extract_keywords(text: str, limit: int = 12) -> list[str]:
    tokens = re.findall(r"[\u4e00-\u9fff]{2,}|[A-Za-z][A-Za-z0-9_-]+", text)
    counts: dict[str, int] = {}
    for token in tokens:
        lowered = token.lower()
        if lowered in STOPWORDS or len(lowered) < 2:
            continue
        counts[lowered] = counts.get(lowered, 0) + 1

    return [
        token
        for token, _count in sorted(
            counts.items(),
            key=lambda item: (-item[1], item[0]),
        )[:limit]
    ]
