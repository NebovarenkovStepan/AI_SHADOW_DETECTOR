from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
import hashlib
import json
import re
import zlib
from urllib.parse import parse_qs, parse_qsl, urlsplit
import uuid

try:
    import brotli
except ImportError:  # Optional: gzip/deflate remain available without this wheel.
    brotli = None

from catalog import Catalog
from device_identity import DeviceIdentityResolver
from events import digest_text, event_base
from file_content import decode_text, extract, redact_structured
from file_store import StoredFileStore
from privacy import clean_url, mask, safe_identity, SECRET_FIELD


PROMPT_KEYS = {
    "prompt", "input", "query", "question", "q", "ask", "command", "task",
    "querystr", "querytext", "searchquery", "searchtext", "utterance",
    "userinput", "userprompt", "userquery", "usertext", "messagetext",
    "messagebody", "requesttext", "questiontext", "inputtext",
}
AMBIGUOUS_PROMPT_KEYS = {"message", "text", "content"}
USER_CONTAINER_KEYS = {
    "usermessage", "userinput", "userprompt", "userquery", "currentmessage",
    "currentprompt", "currentquery", "humanmessage",
}
USER_ROLES = {"user", "human", "enduser"}
NON_USER_ROLES = {"assistant", "model", "system", "developer", "tool", "function"}
TEXT_CONTENT_KEYS = {"content", "text", "inputtext", "parts", "value"}
PROMPT_PARENT_KEYS = {"", "body", "data", "input", "parts", "payload", "request"}
NON_USER_CONTAINER_KEYS = {
    "assistant", "assistantmessage", "developer", "function", "modelresponse",
    "output", "response", "system", "systeminstruction", "systemmessage", "tool",
    "toolresult",
}
HEURISTIC_SKIP_KEYS = {
    "appidentifier", "appversion",
    "analytics", "attachments", "auth", "authorization", "client", "clientid",
    "config", "conversationid", "cookie", "country", "createdat", "csrf",
    "debug", "deviceid", "endpoint", "event", "eventname", "feedback", "fileid",
    "filename", "failureerrormessage", "failurepath", "flushtype", "framework",
    "hash", "headers", "href", "id", "language", "locale", "metadata",
    "method", "mime", "model", "name", "operation", "origin", "path", "requestid",
    "platform", "reason", "retries", "runtime", "sdktype", "sdkversion", "session",
    "sessionid", "settings", "signature", "stacktrace", "statsigoptions", "status",
    "statuscode", "systemname", "systemversion", "tag", "telemetry", "timestamp",
    "timezone", "token", "trace", "traceid", "type", "updatedat", "url", "uri",
    "useragent", "uuid", "version", "xsrf",
}
TELEMETRY_MARKER_KEYS = {
    "appidentifier", "appversion", "eventcount", "failureerrormessage",
    "failurepath", "flushtype", "sdktype", "sdkversion", "statsigoptions",
    "systemname", "systemversion",
}
SEARCH_QUERY_KEYS = {
    "q", "query", "text", "prompt", "question", "ask", "input", "search",
    "searchquery", "querytext", "searchtext",
}
PROMPT_URL = re.compile(
    r"(?:^|[/_.:-])(?:ask|chats?|completions?|conversations?|evaluations?|generate(?:content)?|messages?|prompts?|queries?|responses?|search(?:es)?|streams?|submits?)(?:[/_.?:-]|$)",
    re.I,
)
NON_PROMPT_URL = re.compile(
    r"(?:^|[/_.:-])(?:analytics|beacon|crash|debug|errors?|events?|exceptions?|feedback|heartbeat|logs?|log_?event|metrics|rgstr|sdk_?exception|statsig|status|telemetry)(?:[/_.?:-]|$)",
    re.I,
)
GOOGLE_SEARCH_DOMAIN = re.compile(r"(?:^|.*\.)google\.[a-z.]{2,}$", re.I)
YANDEX_SEARCH_DOMAIN = re.compile(
    r"(?:^|.*\.)(?:yandex\.(?:ru|com|com\.tr|kz|by|uz)|ya\.ru)$", re.I)
ALICE_DOMAIN = re.compile(r"(?:^|.*\.)alice\.yandex\.ru$", re.I)
ARENA_DOMAIN = re.compile(r"(?:^|.*\.)arena\.ai$", re.I)
QWEN_DOMAIN = re.compile(r"(?:^|.*\.)qwen\.ai$", re.I)
PROMPT_SUPPRESS_DOMAIN = re.compile(
    r"(?:^|.*\.)(?:app\.adjust\.com|gator\.volces\.com|aplus\.qwen\.ai|"
    r"googletagmanager\.com|google-analytics\.com)$|"
    r"^(?:analytics\.google\.com|safebrowsing\.googleapis\.com)$", re.I)
SEARCH_PATH = re.compile(r"^/(?:ai|neuro|search|complete/search)(?:/|$)", re.I)
UUID_OR_HASH = re.compile(
    r"^(?:[a-f0-9]{32,}|[a-f0-9]{8}-[a-f0-9-]{27,}|[A-Za-z0-9_-]{48,})$", re.I)
BASE64_OR_TOKEN = re.compile(r"^[A-Za-z0-9+/_=-]{24,}$")
SHORT_MACHINE_TOKEN = re.compile(
    r"^(?=.{12,64}$)(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]+$")
SCREEN_DIMENSION = re.compile(r"^\d{2,5}x\d{2,5}$", re.I)
MIXED_CASE_MACHINE_TOKEN = re.compile(
    r"^(?=.{12,64}$)(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9_-]+$")
HOSTNAME_VALUE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
QWEN_MODEL_VALUE = re.compile(
    r"^qwen\d+(?:\.\d+)?(?:[-_][a-z0-9]+)*$", re.I)
CSS_MACHINE_MARKER = re.compile(
    r"(?:aria-|data-\[|hover:|disabled:|text-|bg-|cursor-|duration-|"
    r"ease-|flex-|font-|gap-|surface-|tertiary)", re.I)
API_OR_ASSET_PATH = re.compile(r"^/(?:api|assets?|backend-api|v\d+)(?:/|$)", re.I)
HEURISTIC_NOISE_VALUES = {
    "banner", "callback", "chat", "datalayer", "default", "direct-battle",
    "false", "g1-1", "main", "model", "none", "null",
    "onloadturnstilecallback", "provider", "true", "undefined", "unknown",
    "web", "web_upgrade", "webupgrade",
}
ARENA_HEURISTIC_NOISE_VALUES = {"blink", "gzip-js", "navigate"}
QWEN_HEURISTIC_NOISE_VALUES = {
    "auto", "guest", "main_chat", "normal", "phase", "prod", "product",
    "production", "qwen_chat", "qwen_web", "summary", "t2t", "win64",
    "windows",
}
ISO_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}


class UnsupportedContentEncoding(ValueError):
    pass


class DecompressedBodyTooLarge(ValueError):
    pass


@dataclass(frozen=True)
class PromptCandidate:
    value: str
    field: str | None
    confidence: float
    method: str


def _zlib_decompress_limited(body: bytes, wbits: int, limit: int) -> bytes:
    decoder = zlib.decompressobj(wbits)
    output = bytearray()
    pending = body
    while pending:
        remaining = limit - len(output)
        if remaining < 0:
            raise DecompressedBodyTooLarge("decompressed body exceeds limit")
        output.extend(decoder.decompress(pending, remaining + 1))
        if len(output) > limit:
            raise DecompressedBodyTooLarge("decompressed body exceeds limit")
        pending = decoder.unconsumed_tail
        if not pending:
            break
    output.extend(decoder.flush(max(1, limit - len(output) + 1)))
    if len(output) > limit:
        raise DecompressedBodyTooLarge("decompressed body exceeds limit")
    return bytes(output)


def _brotli_decompress_limited(body: bytes, limit: int) -> bytes:
    if brotli is None:
        raise UnsupportedContentEncoding("br")
    decoder = brotli.Decompressor()
    output = bytearray()
    for offset in range(0, len(body), 65536):
        output.extend(decoder.process(body[offset:offset + 65536]))
        if len(output) > limit:
            raise DecompressedBodyTooLarge("decompressed body exceeds limit")
    if not decoder.is_finished():
        raise ValueError("incomplete brotli request body")
    return bytes(output)


def _decode_request_body(body: bytes, header: str | None,
                         limit: int) -> tuple[bytes, list[str]]:
    encodings = [item.strip().casefold() for item in (header or "identity").split(",")
                 if item.strip() and item.strip().casefold() != "identity"]
    decoded = body
    for encoding in reversed(encodings):
        if encoding in {"gzip", "x-gzip"}:
            decoded = _zlib_decompress_limited(decoded, zlib.MAX_WBITS | 16, limit)
        elif encoding == "deflate":
            try:
                decoded = _zlib_decompress_limited(decoded, zlib.MAX_WBITS, limit)
            except zlib.error:
                decoded = _zlib_decompress_limited(decoded, -zlib.MAX_WBITS, limit)
        elif encoding == "br":
            decoded = _brotli_decompress_limited(decoded, limit)
        else:
            raise UnsupportedContentEncoding(encoding)
        if len(decoded) > limit:
            raise DecompressedBodyTooLarge("decompressed body exceeds limit")
    return decoded, encodings


def _content_type(value: str | None) -> tuple[str, dict[str, str]]:
    message = BytesParser(policy=policy.default).parsebytes(
        f"Content-Type: {value or 'application/octet-stream'}\r\n\r\n".encode("utf-8"))
    return message.get_content_type().lower(), {
        key.lower(): str(item) for key, item in message.get_params()[1:]
    }


def _normalized(value: object) -> str:
    return "".join(character for character in str(value).casefold()
                   if character.isalnum())


def _role(value: dict, inherited: str = "") -> str:
    raw = value.get("role")
    if raw is None:
        author = value.get("author")
        if isinstance(author, dict):
            raw = author.get("role", author.get("type"))
        elif isinstance(author, str):
            raw = author
    return _normalized(raw if raw is not None else inherited)


def _likely_prompt_url(value: str | None) -> bool:
    return bool(value and PROMPT_URL.search(value) and not NON_PROMPT_URL.search(value))


def _looks_like_telemetry_json(value: object) -> bool:
    """Recognize SDK/analytics envelopes before applying unknown-field heuristics.

    Explicit prompt fields and role-aware user messages are still extracted.  This
    guard only prevents arbitrary SDK metadata strings from becoming prompts.
    """
    markers: set[str] = set()
    stack = [value]
    visited = 0
    while stack and visited < 512:
        node = stack.pop()
        visited += 1
        if isinstance(node, dict):
            for key, child in node.items():
                normalized = _normalized(key)
                if normalized in TELEMETRY_MARKER_KEYS or normalized in {
                    "analytics", "eventname", "eventtype", "measurements",
                    "metrics", "telemetry",
                }:
                    markers.add(normalized)
                if isinstance(child, (dict, list)):
                    stack.append(child)
                elif isinstance(child, str) and re.search(
                        r"(?:conversation\.milestone\.|lost_metrics|post_errors|statsig)",
                        child, re.I):
                    markers.add("telemetryvalue")
        elif isinstance(node, list):
            stack.extend(child for child in node if isinstance(child, (dict, list)))
    return bool(
        "statsigoptions" in markers or "telemetryvalue" in markers or
        len(markers) >= 2
    )


def _url_path(value: str | None) -> str:
    if not value:
        return ""
    try:
        return urlsplit(value).path
    except ValueError:
        return ""


def _search_engine(domain: str | None) -> str | None:
    if not domain:
        return None
    if GOOGLE_SEARCH_DOMAIN.fullmatch(domain):
        return "google"
    if YANDEX_SEARCH_DOMAIN.fullmatch(domain):
        return "yandex"
    return None


def _search_service(domain: str | None, url: str | None,
                    referer: str | None) -> dict | None:
    engine = _search_engine(domain)
    if not engine:
        return None
    if not any(SEARCH_PATH.search(_url_path(candidate)) for candidate in (url, referer)):
        return None
    if engine == "google":
        return {
            "id": "google-search-ai", "name": "Google Search / AI Mode",
            "category": "unapproved", "approved": False, "action": "LOG",
        }
    return {
        "id": "yandex-search-ai", "name": "Yandex Search / Neuro",
        "category": "unapproved", "approved": False, "action": "LOG",
    }


def _blocked_heuristic_key(field: str) -> bool:
    if not field:
        return False
    if field in HEURISTIC_SKIP_KEYS or SECRET_FIELD.search(field):
        return True
    return field.endswith((
        "authorization", "cookie", "hash", "id", "key", "signature", "timestamp",
        "token", "url", "uri", "uuid",
    ))


def _plausible_prompt_text(value: object, field: str = "", strong: bool = False) -> bool:
    if not isinstance(value, str):
        return False
    candidate = value.strip()
    if not candidate or "\x00" in candidate or len(candidate) > 1_000_000:
        return False
    normalized_field = _normalized(field)
    if SECRET_FIELD.search(field) or (not strong and _blocked_heuristic_key(normalized_field)):
        return False
    if strong:
        return True
    if candidate.casefold() in HEURISTIC_NOISE_VALUES:
        return False
    if (API_OR_ASSET_PATH.match(candidate) or BASE64_OR_TOKEN.fullmatch(candidate) or
            SHORT_MACHINE_TOKEN.fullmatch(candidate) or
            SCREEN_DIMENSION.fullmatch(candidate)):
        return False
    if len(candidate) < 2 or not any(character.isalpha() for character in candidate):
        return False
    if UUID_OR_HASH.fullmatch(candidate) or ISO_TIMESTAMP.match(candidate):
        return False
    if re.fullmatch(r"(?:https?|blob|data|file)://\S+", candidate, re.I):
        return False
    if re.fullmatch(r"[\w.+-]+/[\w.+-]+", candidate) and " " not in candidate:
        return False
    return True


def _looks_like_css_machine_value(value: str) -> bool:
    return len(value) >= 80 and len(CSS_MACHINE_MARKER.findall(value)) >= 4


def _service_heuristic_noise(context: dict, candidate: PromptCandidate) -> bool:
    if "heuristic" not in candidate.method.casefold():
        return False
    value = candidate.value.strip()
    folded = value.casefold()
    domain = str(context.get("domain") or "")
    if ARENA_DOMAIN.fullmatch(domain):
        return bool(
            folded in ARENA_HEURISTIC_NOISE_VALUES or
            MIXED_CASE_MACHINE_TOKEN.fullmatch(value) or
            _looks_like_css_machine_value(value)
        )
    if QWEN_DOMAIN.fullmatch(domain):
        return bool(
            folded in QWEN_HEURISTIC_NOISE_VALUES or
            QWEN_MODEL_VALUE.fullmatch(value) or
            HOSTNAME_VALUE.fullmatch(value)
        )
    return False


def _query_candidates(target: str, host: str, likely_prompt: bool,
                      max_fields: int = 1000) -> list[PromptCandidate]:
    if not likely_prompt:
        return []
    if target.startswith("/") and host:
        target = "https://" + host + target
    try:
        query = urlsplit(target).query
        pairs = parse_qsl(query, keep_blank_values=False, max_num_fields=max_fields)
    except (UnicodeError, ValueError):
        return []
    result: list[PromptCandidate] = []
    seen: set[str] = set()
    for key, value in pairs:
        field = _normalized(key)
        strong = field in SEARCH_QUERY_KEYS or field in PROMPT_KEYS
        if not _plausible_prompt_text(value, key, strong=strong) or value in seen:
            continue
        seen.add(value)
        result.append(PromptCandidate(
            value, key, 1.0 if strong else 0.65,
            "url_query_known_field" if strong else "url_query_heuristic"))
        if len(result) >= 128:
            break
    return result


def _json_prompts(value, likely_prompt: bool = False, max_nodes: int = 100000):
    """Extract user-authored text from common chat/API JSON shapes.

    The traversal is deliberately role-aware: assistant/model/system/tool content is
    not emitted, while explicit user containers such as Arena's ``userMessage`` are.
    On a likely prompt endpoint, unknown textual fields are accepted by a bounded
    heuristic so renamed/private frontend fields do not make the prompt invisible.
    """
    result: list[PromptCandidate] = []
    seen: dict[str, int] = {}
    visited = 0

    def add(candidate, field: str | None = None, confidence: float = 1.0,
            method: str = "json_known_field", strong: bool = True) -> None:
        if not _plausible_prompt_text(candidate, field or "", strong=strong):
            return
        assert isinstance(candidate, str)
        index = seen.get(candidate)
        if index is not None:
            if confidence > result[index].confidence:
                result[index] = PromptCandidate(candidate, field, confidence, method)
            return
        if len(result) >= 128:
            return
        seen[candidate] = len(result)
        result.append(PromptCandidate(candidate, field, confidence, method))

    def user_content(node, inherited_role: str = "", depth: int = 0,
                     field: str | None = None) -> None:
        nonlocal visited
        if depth > 64 or visited >= max_nodes:
            return
        visited += 1
        if isinstance(node, str):
            add(node, field, 1.0, "json_user_content")
            return
        if isinstance(node, list):
            for child in node:
                user_content(child, inherited_role, depth + 1, field)
            return
        if not isinstance(node, dict):
            return
        current_role = _role(node, inherited_role)
        if current_role in NON_USER_ROLES:
            return
        item_type = _normalized(node.get("type", ""))
        for key, child in node.items():
            normalized = _normalized(key)
            if normalized in {"role", "author", "type"}:
                continue
            if normalized in TEXT_CONTENT_KEYS:
                if normalized != "value" or item_type in {"text", "inputtext", "plaintext"}:
                    user_content(child, current_role, depth + 1, str(key))
            elif normalized in USER_CONTAINER_KEYS:
                user_content(child, "user", depth + 1, str(key))

    def walk(node, parent: str = "", inherited_role: str = "", depth: int = 0) -> None:
        nonlocal visited
        if depth > 64 or visited >= max_nodes:
            return
        visited += 1
        if isinstance(node, list):
            for child in node:
                walk(child, parent, inherited_role, depth + 1)
            return
        if isinstance(node, str):
            if (likely_prompt and inherited_role not in NON_USER_ROLES and
                    _plausible_prompt_text(node, parent, strong=False)):
                add(node, parent or None, 0.65, "json_text_heuristic", strong=False)
            return
        if not isinstance(node, dict):
            return
        current_role = _role(node, inherited_role)
        if current_role in NON_USER_ROLES:
            return
        for key, child in node.items():
            normalized = _normalized(key)
            if normalized in {"role", "author", "type"}:
                continue
            if normalized in NON_USER_CONTAINER_KEYS:
                continue
            if normalized in USER_CONTAINER_KEYS:
                user_content(child, "user", depth + 1, str(key))
                continue
            if normalized in {"content", "parts"} and current_role in USER_ROLES:
                user_content(child, current_role, depth + 1, str(key))
                continue
            if normalized in PROMPT_KEYS:
                if isinstance(child, str):
                    if normalized != "text" or current_role in USER_ROLES or likely_prompt:
                        add(child, str(key), 1.0, "json_known_field")
                else:
                    walk(child, normalized, current_role, depth + 1)
                continue
            if normalized in AMBIGUOUS_PROMPT_KEYS:
                allowed = current_role in USER_ROLES or (
                    likely_prompt and parent in PROMPT_PARENT_KEYS)
                if allowed:
                    if isinstance(child, str):
                        add(child, str(key), 0.95, "json_context_field")
                    else:
                        user_content(child, current_role, depth + 1, str(key))
                    continue
            if (likely_prompt and isinstance(child, str) and
                    _plausible_prompt_text(child, str(key), strong=False)):
                add(child, str(key), 0.65, "json_text_heuristic", strong=False)
                continue
            walk(child, normalized, current_role, depth + 1)

    walk(value)
    return result


def _serialized_prompt_candidates(value: str, field: str, likely_prompt: bool,
                                  max_nodes: int) -> list[PromptCandidate]:
    stripped = value.lstrip()
    if stripped.startswith(("{", "[", '"')):
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, UnicodeError):
            parsed = None
        if parsed is not None:
            candidates = _json_prompts(
                parsed, likely_prompt=likely_prompt, max_nodes=max_nodes)
            if candidates:
                return candidates
    normalized = _normalized(field)
    strong = normalized in PROMPT_KEYS or normalized in SEARCH_QUERY_KEYS
    if (strong or likely_prompt) and _plausible_prompt_text(value, field, strong=strong):
        return [PromptCandidate(
            value, field, 1.0 if strong else 0.65,
            "form_known_field" if strong else "form_text_heuristic")]
    return []


def _opaque_prompt_candidates(body: bytes, max_candidates: int = 128) -> list[PromptCandidate]:
    chunks = re.split(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", body)
    result: list[PromptCandidate] = []
    seen: set[str] = set()
    for raw_chunk in chunks:
        try:
            candidate = raw_chunk.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            continue
        if candidate in seen or not _plausible_prompt_text(
                candidate, "opaque_body", strong=False):
            continue
        letters = sum(character.isalpha() for character in candidate)
        punctuation = sum(
            not character.isalnum() and not character.isspace() for character in candidate)
        human_shape = (
            any(character.isspace() for character in candidate) or
            (len(candidate) >= 4 and candidate.isalpha() and
             any(ord(character) > 127 for character in candidate))
        )
        if (not human_shape or letters < 3 or letters / len(candidate) < 0.45 or
                punctuation / len(candidate) > 0.2):
            continue
        seen.add(candidate)
        result.append(PromptCandidate(
            candidate, "opaque_body", 0.45, "opaque_utf8_heuristic"))
        if len(result) >= max_candidates:
            break
    return result


def _multipart_parts(content_type: str, body: bytes):
    message = BytesParser(policy=policy.default).parsebytes(
        b"MIME-Version: 1.0\r\nContent-Type: " + content_type.encode("ascii", "strict") +
        b"\r\n\r\n" + body)
    if not message.is_multipart():
        raise ValueError("invalid_multipart_body")
    for part in message.iter_parts():
        if part.is_multipart():
            continue
        yield part


class Analyzer:
    def __init__(self, config: dict, writer, health):
        self.config = config
        self.writer = writer
        self.health = health
        self.catalog = Catalog(config["catalog"])
        self.file_store = StoredFileStore(config["stored_files"])
        self.device_identity = DeviceIdentityResolver(config["device_identity"])

    def _context(self, request: dict, icap_headers: dict[str, str]) -> dict:
        clean, domain, port = clean_url(request["target"])
        if clean is None:
            host = request["headers"].get("host", "")
            target = request["target"]
            if target.startswith("/") and host:
                clean, domain, port = clean_url("https://" + host + target)
        referer, _, _ = clean_url(request["headers"].get("referer", ""))
        search_service = _search_service(domain, clean, referer)
        service = self.catalog.match(domain) or search_service
        alice_service = bool(
            domain and ALICE_DOMAIN.fullmatch(domain) and
            service and service.get("id") == "yandex-alice")
        prompt_context = bool(
            _likely_prompt_url(clean) or _likely_prompt_url(referer) or
            search_service or alice_service)
        if NON_PROMPT_URL.search(clean or "") and not _likely_prompt_url(referer):
            prompt_context = False
        suppress_prompts = bool(domain and PROMPT_SUPPRESS_DOMAIN.fullmatch(domain))
        if suppress_prompts:
            prompt_context = False
        device_ip = safe_identity(icap_headers.get("x-client-ip"), 64)
        return {
            "sensor_id": self.config["sensor_id"],
            "policy_id": self.config["policy"]["id"],
            "policy_version": str(self.config["policy"]["version"]),
            "catalog_version": self.catalog.version,
            "user_name": safe_identity(icap_headers.get("x-authenticated-user")),
            "device_ip": device_ip,
            "device_mac": self.device_identity.mac_for(device_ip),
            "squid_transaction_id": safe_identity(icap_headers.get("x-squid-request-id")),
            "domain": domain,
            "url": clean,
            "destination_port": port or (443 if clean and clean.startswith("https:") else 80),
            "method": request["method"],
            "user_agent": safe_identity(request["headers"].get("user-agent"), 512),
            "content_length": len(request["body"]),
            "prompt_context": prompt_context,
            "suppress_prompts": suppress_prompts,
            "search_context": bool(search_service),
            "service": service or {
                "id": "uncatalogued", "name": "Uncatalogued web service",
                "category": "uncatalogued", "approved": False, "action": "LOG"
            },
        }

    @staticmethod
    def _domain_classification(context: dict) -> str | None:
        category = context["service"].get("category")
        if category == "unapproved":
            return "UNAPPROVED_AI_DOMAIN"
        if category == "uncatalogued":
            return "UNCATALOGUED_DOMAIN"
        return None

    def _set_request_body(self, event: dict, body: bytes, text: str, body_format: str,
                          mime: str, encoding: str | None, already_redacted: bool = False,
                          reason: str | None = None) -> None:
        if not self.config["request_body"]["enabled"]:
            event.update(
                request_body_status="DISABLED",
                request_body_reason="request_body_logging_disabled",
                request_body_length=len(body),
                request_body_sha256=hashlib.sha256(body).hexdigest(),
            )
            return
        cleaned, categories = mask(text, preserve_whitespace=True)
        maximum = self.config["request_body"]["max_characters"]
        truncated = len(cleaned) > maximum
        event.update(
            request_body=cleaned[:maximum],
            request_body_format=body_format,
            request_body_encoding=encoding,
            request_body_status="TRUNCATED" if truncated else "EXTRACTED",
            request_body_reason="request_body_character_limit" if truncated else reason,
            request_body_length=len(body),
            request_body_sha256=hashlib.sha256(body).hexdigest(),
            request_body_truncated=truncated,
            request_body_redacted=already_redacted or cleaned != text,
            mime=mime,
            content_visibility="PARTIAL" if truncated else "FULL",
            classifications=sorted(set(event["classifications"] + categories)),
        )

    @staticmethod
    def _set_request_body_unavailable(event: dict, body: bytes, status: str,
                                      reason: str) -> None:
        event.update(
            request_body_status=status,
            request_body_reason=reason,
            request_body_length=len(body),
            request_body_sha256=hashlib.sha256(body).hexdigest() if body else None,
            content_visibility="ERROR" if status == "ERROR" else "METADATA_ONLY",
        )

    def _prompt_event(self, context: dict, value: str, field: str | None = None,
                      confidence: float = 1.0,
                      method: str = "known_prompt_field") -> dict:
        event = event_base(context, "prompt")
        cleaned, categories = mask(value, preserve_whitespace=True)
        event.update(
            prompt_length=len(value),
            prompt_hash=digest_text(value),
            masked_evidence=cleaned[:65536],
            classifications=categories,
            content_visibility="FULL" if len(cleaned) <= 65536 else "PARTIAL",
            confidence=confidence,
            detection_method=f"squid_icap_reqmod_{method}",
        )
        if field:
            event["multipart_field"] = field[:256]
        return event

    def _append_prompt(self, events: list[dict], context: dict,
                       candidate: PromptCandidate) -> None:
        if context.get("suppress_prompts") or _service_heuristic_noise(context, candidate):
            return
        prompt_hash = digest_text(candidate.value)
        for event in events:
            if event.get("object_type") != "prompt" or event.get("prompt_hash") != prompt_hash:
                continue
            if candidate.confidence > (event.get("confidence") or 0):
                event.update(
                    confidence=candidate.confidence,
                    detection_method=f"squid_icap_reqmod_{candidate.method}",
                    multipart_field=(candidate.field or "")[:256] or None,
                )
            return
        events.append(self._prompt_event(
            context, candidate.value, candidate.field,
            candidate.confidence, candidate.method))

    def _record_json_body(self, root: dict, events: list[dict], context: dict,
                          body: bytes, text: str, text_encoding: str | None,
                          mime: str, parsed, reason: str | None = None) -> None:
        redacted_text, structured_redacted = redact_structured(
            text, ".json", "application/json", self.config["extraction_limits"]["max_nodes"])
        redacted_text = json.dumps(
            json.loads(redacted_text), ensure_ascii=False, separators=(",", ":"))
        self._set_request_body(
            root, body, redacted_text, "json", mime, text_encoding,
            already_redacted=structured_redacted, reason=reason)
        allow_unknown_fields = (
            context.get("prompt_context", False) and
            not _looks_like_telemetry_json(parsed)
        )
        prompts = _json_prompts(
            parsed, likely_prompt=allow_unknown_fields,
            max_nodes=self.config["extraction_limits"]["max_nodes"])
        for candidate in prompts:
            self._append_prompt(events, context, candidate)

    def _file_event(self, context: dict, name: str, mime: str, charset: str | None,
                    payload: bytes, field: str | None, remaining: int) -> tuple[dict, int]:
        event = event_base(context, "file")
        result, categories = extract(
            payload, name, mime, charset, self.config["file_content"],
            self.config["extraction_limits"], remaining)
        event.update(
            file_name=safe_identity(name, 512),
            file_name_source="multipart_filename",
            file_sha256=hashlib.sha256(payload).hexdigest(),
            file_size=len(payload),
            mime=mime,
            multipart_field=safe_identity(field),
            classifications=categories,
            content_visibility=(
                "FULL" if result["file_content_status"] == "EXTRACTED" else
                "PARTIAL" if result["file_content_status"] == "TRUNCATED" else
                "METADATA_ONLY"
            ),
            **result,
        )
        stored_id, stored, stored_reason = self.file_store.store(payload)
        event.update(
            stored_file_id=stored_id,
            stored_file_available=stored,
            stored_file_reason=stored_reason,
        )
        used = len(result.get("file_content") or "")
        return event, used

    def analyze(self, request: dict, icap_headers: dict[str, str]) -> tuple[str, list[dict], str]:
        self.health.add("requests")
        context = self._context(request, icap_headers)
        root_id = str(uuid.uuid4())
        context["root_event_id"] = root_id
        root = event_base(context, "request", root_id)
        root["correlation_id"] = None
        domain_classification = self._domain_classification(context)
        if domain_classification:
            root["classifications"] = [domain_classification]
        events = [root]
        for candidate in _query_candidates(
                request["target"], request["headers"].get("host", ""),
                context.get("prompt_context", False)):
            self._append_prompt(events, context, candidate)
        limitations: list[str] = []
        wire_body = request["body"]
        encoding = request["headers"].get("content-encoding", "identity")
        try:
            body, decoded_encodings = _decode_request_body(
                wire_body, encoding, self.config["server"]["max_body_bytes"])
        except UnsupportedContentEncoding:
            limitations.append("unsupported_request_content_encoding")
            self._set_request_body_unavailable(
                root, wire_body, "SKIPPED", "unsupported_request_content_encoding")
            body = b""
            decode_failed = True
        except DecompressedBodyTooLarge:
            limitations.append("decompressed_request_body_too_large")
            self._set_request_body_unavailable(
                root, wire_body, "SKIPPED", "decompressed_request_body_too_large")
            body = b""
            decode_failed = True
        except Exception:
            limitations.append("request_body_decompression_failed")
            self._set_request_body_unavailable(
                root, wire_body, "ERROR", "request_body_decompression_failed")
            body = b""
            decode_failed = True
        else:
            decode_failed = False
            limitations.extend(
                f"request_body_decompressed_{item}" for item in decoded_encodings)
        if body and not decode_failed:
            try:
                raw_type = request["headers"].get("content-type", "application/octet-stream")
                mime, parameters = _content_type(raw_type)
                root["mime"] = mime
                if mime == "multipart/form-data":
                    remaining = self.config["file_content"]["max_request_characters"]
                    fields: dict[str, list[str]] = {}
                    multipart_redacted = False
                    has_files = False
                    for part in _multipart_parts(raw_type, body):
                        payload = part.get_payload(decode=True) or b""
                        name = part.get_filename()
                        field = part.get_param("name", header="content-disposition")
                        part_mime = part.get_content_type().lower()
                        if name:
                            has_files = True
                            item, used = self._file_event(
                                context, name, part_mime, part.get_content_charset(), payload, field, remaining)
                            remaining = max(0, remaining - used)
                            events.append(item)
                        elif field:
                            try:
                                text, _ = decode_text(
                                    payload, part.get_content_charset(),
                                    self.config["request_body"].get("legacy_text_encoding"))
                            except Exception:
                                limitations.append("multipart_field_decode_failed")
                                continue
                            for candidate in _serialized_prompt_candidates(
                                    text, field, context.get("prompt_context", False),
                                    self.config["extraction_limits"]["max_nodes"]):
                                self._append_prompt(events, context, candidate)
                            if SECRET_FIELD.search(field):
                                fields.setdefault(field, []).append("[SECRET]")
                                multipart_redacted = True
                            else:
                                fields.setdefault(field, []).append(text)
                    if fields:
                        summary = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
                        self._set_request_body(
                            root, body, summary, "multipart_fields", mime, "utf-8",
                            already_redacted=multipart_redacted,
                            reason="multipart_file_bytes_logged_as_file_events" if has_files else None)
                    else:
                        self._set_request_body_unavailable(
                            root, body, "SKIPPED", "multipart_contains_files_only")
                elif mime == "application/json" or mime.endswith("+json"):
                    text, text_encoding = decode_text(
                        body, parameters.get("charset"),
                        self.config["request_body"].get("legacy_text_encoding"))
                    parsed = json.loads(text)
                    self._record_json_body(
                        root, events, context, body, text, text_encoding, mime, parsed)
                elif mime == "application/x-www-form-urlencoded":
                    text, text_encoding = decode_text(
                        body, parameters.get("charset"),
                        self.config["request_body"].get("legacy_text_encoding"))
                    form = parse_qs(text, keep_blank_values=True, max_num_fields=1000)
                    safe_form = {}
                    form_redacted = False
                    for key, values in form.items():
                        for item in values:
                            for candidate in _serialized_prompt_candidates(
                                    item, key, context.get("prompt_context", False),
                                    self.config["extraction_limits"]["max_nodes"]):
                                self._append_prompt(events, context, candidate)
                        if SECRET_FIELD.search(key):
                            safe_form[key] = ["[SECRET]"] * len(values)
                            form_redacted = True
                        else:
                            safe_form[key] = values
                    self._set_request_body(
                        root, body,
                        json.dumps(safe_form, ensure_ascii=False, separators=(",", ":")),
                        "form", mime, text_encoding, already_redacted=form_redacted)
                elif mime.startswith("text/"):
                    text, text_encoding = decode_text(
                        body, parameters.get("charset"),
                        self.config["request_body"].get("legacy_text_encoding"))
                    stripped = text.lstrip()
                    parsed = None
                    if stripped.startswith(("{", "[", '"')):
                        try:
                            parsed = json.loads(text)
                        except json.JSONDecodeError:
                            pass
                    if isinstance(parsed, (dict, list, str)):
                        self._record_json_body(
                            root, events, context, body, text, text_encoding, mime, parsed,
                            reason="json_detected_in_text_body")
                    else:
                        self._set_request_body(root, body, text, "text", mime, text_encoding)
                        if (context.get("prompt_context") and
                                _plausible_prompt_text(text, "body", strong=False)):
                            self._append_prompt(events, context, PromptCandidate(
                                text, "body", 0.75, "text_body_heuristic"))
                elif (mime == "application/octet-stream" and
                      body.lstrip()[:1] in {b"{", b"[", b'"'}):
                    text, text_encoding = decode_text(
                        body, parameters.get("charset"),
                        self.config["request_body"].get("legacy_text_encoding"))
                    parsed = json.loads(text)
                    self._record_json_body(
                        root, events, context, body, text, text_encoding, mime, parsed,
                        reason="json_detected_without_content_type")
                else:
                    limitations.append("unsupported_request_content_type")
                    self._set_request_body_unavailable(
                        root, body, "SKIPPED", "unsupported_request_content_type")
                    if context.get("prompt_context"):
                        candidates = _opaque_prompt_candidates(body)
                        if candidates:
                            limitations.append("heuristic_text_extracted_from_opaque_body")
                        for candidate in candidates:
                            self._append_prompt(events, context, candidate)
            except Exception:
                limitations.append("request_body_parse_failed")
                self._set_request_body_unavailable(
                    root, body, "ERROR", "request_body_parse_failed")
        elif not decode_failed:
            self._set_request_body_unavailable(root, body, "SKIPPED", "empty_request_body")
        root["limitations"] = limitations
        for event in events:
            event["action"] = "LOG"
            if domain_classification:
                event["classifications"] = sorted(
                    set(event["classifications"] + [domain_classification]))
        self.writer.write_many(events)
        self.health.add("allowed")
        return "LOG", events, "analyzed_without_enforcement"
