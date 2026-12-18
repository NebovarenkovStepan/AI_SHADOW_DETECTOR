"""Small, deterministic redaction layer. It never receives HTTP auth/cookie headers."""
from __future__ import annotations

import re
from urllib.parse import quote, unquote, urlsplit, urlunsplit

SECRET_FIELD = re.compile(r"(?i)authorization|cookie|password|passwd|secret|token|api.?key")
PATTERNS = [
    ("SECRET", re.compile(r"(?i)\b(?:bearer|basic)\s+[a-z0-9+/_.=-]+")),
    ("SECRET", re.compile(r"\b(?:sk-|AIza|ghp_|gho_|xox[baprs]-)[A-Za-z0-9_-]{8,}\b")),
    ("SECRET", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
    ("SECRET", re.compile(
        r"""(?i)\b(?:password|passwd|token|secret|api[_ -]?key|authorization|cookie)\b["']?"""
        r"""\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&]+)""")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE", re.compile(r"(?<!\w)\+?\d[\d ()-]{8,}\d(?!\w)")),
]


def mask(value: str, preserve_whitespace: bool = False) -> tuple[str, list[str]]:
    categories = set()
    for category, pattern in PATTERNS:
        if pattern.search(value):
            categories.add(category)
            value = pattern.sub(f"[{category}]", value)
    value = "".join(
        c if (ord(c) >= 32 and ord(c) != 127) or
        (preserve_whitespace and c in "\r\n\t") else " "
        for c in value
    )
    return value, sorted(categories)


def clean_url(value: str) -> tuple[str | None, str | None, int | None]:
    """Keep scheme/host/path; remove credentials, query and fragment."""
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").rstrip(".").lower()
        if not host or parsed.scheme not in {"http", "https"}:
            return None, None, None
        netloc = f"[{host}]" if ":" in host else host
        if parsed.port:
            netloc += f":{parsed.port}"
        path = quote(mask(unquote(parsed.path))[0], safe="/:@")
        return urlunsplit((parsed.scheme, netloc, path, "", "")), host, parsed.port
    except (UnicodeError, ValueError):
        return None, None, None


def safe_identity(value: str | None, limit: int = 256) -> str | None:
    if not value:
        return None
    value = unquote(value)
    cleaned = "".join(c for c in value if 32 <= ord(c) < 127 or ord(c) >= 160)
    return cleaned[:limit] or None
