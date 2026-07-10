import csv
import re
import zipfile
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from xml.etree import ElementTree

from mcc.nas.config import NasConfig
from mcc.nas.db import connect, fetch_files, latest_scan_run_id, log_audit, utc_now


MAX_EXTRACT_CHARS = 50_000
SUMMARY_CHARS = 800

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
            path = config.raw_import_path / str(file_row["relative_path"])

            if not int(file_row["is_parseable"]):
                unsupported += 1
                extracted = ExtractedText(
                    status=str(file_row["parser_status"]),
                    text="",
                    error=None,
                )
            else:
                try:
                    extracted = extract_text(path, suffix)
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
    if suffix in {".txt", ".md"}:
        return ExtractedText(
            status="success",
            text=path.read_text(encoding="utf-8", errors="replace"),
        )

    if suffix == ".csv":
        return ExtractedText(
            status="success",
            text=extract_csv_text(path),
        )

    if suffix == ".docx":
        return ExtractedText(
            status="success",
            text=extract_docx_text(path),
        )

    if suffix == ".xlsx":
        return ExtractedText(
            status="success",
            text=extract_xlsx_text(path),
        )

    if suffix == ".pptx":
        return ExtractedText(
            status="success",
            text=extract_pptx_text(path),
        )

    if suffix == ".pdf":
        return extract_pdf_text(path)

    return ExtractedText(
        status="unsupported",
        text="",
        error=f"不支持的文件类型: {suffix}",
    )


def extract_csv_text(path: Path) -> str:
    raw = path.read_text(encoding="utf-8", errors="replace")
    output = StringIO()
    reader = csv.reader(StringIO(raw))
    for row in reader:
        output.write(" ".join(cell.strip() for cell in row if cell.strip()))
        output.write("\n")
    return output.getvalue()


def extract_docx_text(path: Path) -> str:
    with zipfile.ZipFile(path) as archive:
        xml = archive.read("word/document.xml")
    return xml_text(xml)


def extract_xlsx_text(path: Path) -> str:
    texts: list[str] = []
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        for name in names:
            if name == "xl/sharedStrings.xml" or (
                name.startswith("xl/worksheets/")
                and name.endswith(".xml")
            ):
                texts.append(xml_text(archive.read(name)))
    return "\n".join(part for part in texts if part)


def extract_pptx_text(path: Path) -> str:
    texts: list[str] = []
    with zipfile.ZipFile(path) as archive:
        for name in sorted(archive.namelist()):
            if name.startswith("ppt/slides/slide") and name.endswith(".xml"):
                texts.append(xml_text(archive.read(name)))
    return "\n".join(part for part in texts if part)


def extract_pdf_text(path: Path) -> ExtractedText:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        return ExtractedText(
            status="unsupported",
            text="",
            error="缺少 pypdf 依赖，无法解析 PDF。",
        )

    reader = PdfReader(str(path))
    texts = [
        page.extract_text() or ""
        for page in reader.pages
    ]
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

