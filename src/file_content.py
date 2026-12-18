"""Bounded extraction of text from uploaded files. Original bytes are never persisted."""
from __future__ import annotations

import codecs
import csv
import io
import json
from pathlib import PurePosixPath
import re
import time
import zipfile

from privacy import mask, SECRET_FIELD

TEXT_EXTENSIONS = {
    ".txt", ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".xml", ".md", ".log",
    ".yaml", ".yml", ".py", ".js", ".ts", ".sql", ".css", ".html", ".ini", ".cfg",
    ".toml", ".sh", ".ps1",
}
TEXT_MIMES = {
    "application/json", "application/xml", "application/csv", "application/javascript",
    "application/x-ndjson",
}
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
WORD_NS = {
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
}


class ExtractionError(ValueError):
    pass


def decode_text(data: bytes, charset: str | None, fallback: str | None) -> tuple[str, str]:
    if data.startswith(codecs.BOM_UTF8):
        encoding = "utf-8-sig"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif charset:
        try:
            encoding = codecs.lookup(charset).name
        except LookupError as exc:
            raise ExtractionError("unsupported_text_encoding") from exc
        if encoding not in {"utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "cp1251"}:
            raise ExtractionError("unsupported_text_encoding")
    else:
        encoding = "utf-8"
    try:
        text = data.decode(encoding, errors="strict")
    except UnicodeError as exc:
        if charset or encoding != "utf-8" or not fallback:
            raise ExtractionError("invalid_text_encoding") from exc
        encoding = fallback
        try:
            text = data.decode(encoding, errors="strict")
        except UnicodeError as fallback_exc:
            raise ExtractionError("invalid_text_encoding") from fallback_exc
    if any((ord(c) < 32 and c not in "\r\n\t") or 127 <= ord(c) <= 159 for c in text):
        raise ExtractionError("binary_or_control_data")
    return text, encoding


def redact_structured(text: str, extension: str, mime: str, max_nodes: int) -> tuple[str, bool]:
    changed = False
    nodes = 0

    def visit(value):
        nonlocal changed, nodes
        nodes += 1
        if nodes > max_nodes:
            raise ExtractionError("file_content_structure_limit")
        if isinstance(value, dict):
            for key, child in value.items():
                if SECRET_FIELD.search(str(key)):
                    value[key] = "[SECRET]"
                    changed = True
                else:
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    if extension == ".json" or mime == "application/json" or mime.endswith("+json"):
        value = json.loads(text)
        visit(value)
        return (json.dumps(value, ensure_ascii=False, indent=2), True) if changed else (text, False)
    if extension in {".csv", ".tsv"} or mime in {"text/csv", "application/csv", "text/tab-separated-values"}:
        try:
            dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel_tab if extension == ".tsv" else csv.excel
        reader = csv.reader(io.StringIO(text), dialect)
        header = next(reader, [])
        protected = [index for index, name in enumerate(header) if SECRET_FIELD.search(name)]
        if protected:
            output = io.StringIO()
            writer = csv.writer(output, dialect, lineterminator="\n")
            writer.writerow(header)
            for row in reader:
                nodes += 1
                if nodes > max_nodes:
                    raise ExtractionError("file_content_structure_limit")
                for index in protected:
                    if index < len(row):
                        row[index] = "[SECRET]"
                        changed = True
                writer.writerow(row)
            return output.getvalue(), changed
    return text, False


def extract_docx(data: bytes, limits: dict, deadline: float) -> str:
    from defusedxml.ElementTree import fromstring

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > limits["archive_entries"]:
            raise ExtractionError("docx_entry_limit")
        total = 0
        names = set()
        for entry in entries:
            if time.monotonic() > deadline:
                raise ExtractionError("file_content_timeout")
            if entry.filename in names:
                raise ExtractionError("docx_duplicate_entry")
            names.add(entry.filename)
            total += entry.file_size
            if total > limits["archive_bytes"]:
                raise ExtractionError("docx_uncompressed_size_limit")
            if entry.file_size / max(1, entry.compress_size) > limits["archive_ratio"]:
                raise ExtractionError("docx_compression_ratio_limit")
        if "word/document.xml" not in names:
            raise ExtractionError("docx_main_document_missing")
        with archive.open("word/document.xml") as source:
            xml = source.read(limits["archive_bytes"] + 1)
        if len(xml) > limits["archive_bytes"]:
            raise ExtractionError("docx_xml_size_limit")
        root = fromstring(xml, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        result = []
        for node in root.iter():
            namespace, _, tag = node.tag.lstrip("{").partition("}")
            if namespace not in WORD_NS:
                continue
            if tag == "p" and result:
                result.append("\n")
            elif tag == "t":
                result.append(node.text or "")
            elif tag in {"br", "cr"}:
                result.append("\n")
            elif tag == "tab":
                result.append("\t")
        return "".join(result)


def extract_pdf(data: bytes, config: dict, limits: dict, deadline: float) -> tuple[str, bool]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data), strict=True)
    if reader.is_encrypted:
        raise ExtractionError("encrypted_pdf")
    texts = []
    stream_bytes = 0
    for index, page in enumerate(reader.pages[:config["max_pdf_pages"]]):
        if time.monotonic() > deadline:
            raise ExtractionError("file_content_timeout")
        contents = page.get_contents()
        stream_bytes += len(contents.get_data()) if contents is not None else 0
        if stream_bytes > limits["archive_bytes"]:
            raise ExtractionError("pdf_content_stream_size_limit")
        texts.append(page.extract_text() or "")
    return "\n".join(texts), len(reader.pages) > config["max_pdf_pages"]


def extract(data: bytes, name: str, mime: str, charset: str | None, config: dict,
            limits: dict, remaining: int) -> tuple[dict, list[str]]:
    result = {
        "file_content": None, "file_content_format": None, "file_content_scope": None,
        "file_content_encoding": None, "file_content_status": "DISABLED",
        "file_content_reason": "file_content_logging_disabled",
        "file_content_truncated": False, "file_content_redacted": False,
    }
    if not config["enabled"]:
        return result, []
    result.update(file_content_status="SKIPPED", file_content_reason=None)
    if len(data) > config["max_file_bytes"]:
        result["file_content_reason"] = "file_content_file_size_limit"
        return result, []
    if remaining <= 0:
        result["file_content_reason"] = "file_content_request_budget_exhausted"
        return result, []
    extension = PurePosixPath(name.replace("\\", "/")).suffix.lower()
    deadline = time.monotonic() + config["timeout_ms"] / 1000
    page_limit = False
    try:
        if data.startswith(b"%PDF-") or mime == "application/pdf" or extension == ".pdf":
            result.update(file_content_format="pdf", file_content_scope="text_layer")
            text, page_limit = extract_pdf(data, config, limits, deadline)
        elif extension == ".docx" or mime == DOCX_MIME:
            result.update(file_content_format="docx", file_content_scope="main_document")
            text = extract_docx(data, limits, deadline)
        elif data.startswith((b"PK\x03\x04", b"\x89PNG", b"\xff\xd8", b"\x1f\x8b", b"MZ")):
            raise ExtractionError("unsupported_binary_format")
        elif mime.startswith("text/") or mime in TEXT_MIMES or mime.endswith(("+json", "+xml")) or extension in TEXT_EXTENSIONS:
            result.update(file_content_format="text", file_content_scope="file")
            text, result["file_content_encoding"] = decode_text(
                data, charset, config.get("legacy_text_encoding"))
        else:
            raise ExtractionError("unsupported_file_format")
        if not text.strip() and result["file_content_format"] in {"pdf", "docx"}:
            raise ExtractionError(
                "pdf_no_text_layer_or_scanned" if result["file_content_format"] == "pdf"
                else "docx_no_main_document_text")
        original = text
        structured = False
        if result["file_content_format"] == "text":
            text, structured = redact_structured(text, extension, mime, limits["max_nodes"])
        cleaned, categories = mask(text, preserve_whitespace=True)
        if structured:
            categories = sorted(set(categories + ["SECRET"]))
        maximum = min(config["max_characters"], remaining)
        truncated = len(cleaned) > maximum or page_limit
        result.update(
            file_content=cleaned[:maximum],
            file_content_status="TRUNCATED" if truncated else "EXTRACTED",
            file_content_truncated=truncated,
            file_content_redacted=cleaned != original,
        )
        if len(cleaned) > maximum:
            result["file_content_reason"] = (
                "file_content_request_character_limit"
                if remaining < config["max_characters"] else "file_content_character_limit")
        elif page_limit:
            result["file_content_reason"] = "pdf_page_limit"
        return result, categories
    except ExtractionError as exc:
        result["file_content_reason"] = str(exc)
    except Exception:
        result.update(file_content_status="ERROR", file_content_reason="file_content_extraction_failed")
    return result, []
