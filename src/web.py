from __future__ import annotations

from collections import deque
import base64
import binascii
from datetime import datetime, timezone
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import ssl
import threading
import time
from urllib.parse import parse_qs, quote, urlsplit


REQUEST_ID = re.compile(r"^[a-f0-9-]{36}$")
FILE_ID = re.compile(r"^[a-f0-9]{64}$")
PERIOD_SECONDS = {
    "1h": 3600,
    "6h": 6 * 3600,
    "24h": 24 * 3600,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
    "all": None,
}
HIDDEN_HEURISTIC_FIELDS = {
    "appidentifier", "appversion", "eventcount", "exception",
    "failureerrormessage", "failurepath", "flushtype", "framework", "locale",
    "platform", "reason", "retries", "runtime", "sdktype", "sdkversion",
    "stacktrace", "statsigoptions", "statuscode", "systemname", "systemversion",
    "tag",
}
SEARCH_PROMPT_FIELDS = {
    "ask", "input", "prompt", "q", "query", "querytext", "search",
    "searchquery", "searchtext", "text",
}
SEARCH_SERVICE_IDS = {"google-search-ai", "yandex-search-ai"}
GOOGLE_DOMAIN = re.compile(r"(?:^|.*\.)google\.[a-z.]{2,}$", re.I)
YANDEX_DOMAIN = re.compile(
    r"(?:^|.*\.)(?:yandex\.(?:ru|com|com\.tr|kz|by|uz)|ya\.ru)$", re.I)
ARENA_DOMAIN = re.compile(r"(?:^|.*\.)arena\.ai$", re.I)
QWEN_DOMAIN = re.compile(r"(?:^|.*\.)qwen\.ai$", re.I)
TELEMETRY_HINT = re.compile(
    r"(?:conversation\.milestone\.|codex_apps_native|lost_metrics|post_errors|sdk_?exception|statsig)",
    re.I,
)
MACHINE_TOKEN = re.compile(r"^[A-Za-z0-9_.:+/=-]+$")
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
STATIC_ASSET_DOMAIN = re.compile(
    r"(?:^|.*\.)(?:app\.adjust\.com|gstatic\.com|portal101\.cn|gator\.volces\.com|"
    r"aplus\.qwen\.ai|googletagmanager\.com|google-analytics\.com)$|"
    r"^(?:analytics\.google\.com|challenges\.cloudflare\.com|"
    r"safebrowsing\.googleapis\.com)$", re.I)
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
UNCATALOGUED_NOISE_VALUES = {
    "default", "false", "filescache", "none", "null", "peoplecache", "true",
    "undefined", "unknown",
}
INCREMENTAL_QUERY_SECONDS = 5


LOGIN_HTML = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Proxy — вход</title><style>
body{margin:0;background:#0b1020;color:#e7ecf5;font:16px system-ui;display:grid;place-items:center;min-height:100vh}
form{width:min(360px,calc(100% - 40px));background:#151c30;padding:28px;border-radius:16px;box-shadow:0 20px 60px #0008}
h1{font-size:22px;margin:0 0 20px}label{display:block;margin:14px 0 6px;color:#aebbd2}
input{box-sizing:border-box;width:100%;padding:11px;border:1px solid #36415b;border-radius:8px;background:#0d1426;color:#fff}
button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:8px;background:#6d5dfc;color:#fff;font-weight:700;cursor:pointer}
.error{color:#ff9a9a;min-height:20px}.hint{font-size:12px;color:#8190aa;margin-top:16px}</style></head>
<body><form method="post" action="/login"><h1>AI Proxy Analyzer</h1><div class="error">__ERROR__</div>
<label>Логин</label><input name="username" autocomplete="username" required autofocus>
<label>Пароль</label><input type="password" name="password" autocomplete="current-password" required>
<button type="submit">Войти</button><div class="hint">Read-only журнал запросов и файлов</div></form></body></html>"""


DASHBOARD_HTML = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Proxy Analyzer</title><style>
:root{color-scheme:dark}body{margin:0;background:#09101d;color:#e7edf7;font:14px system-ui}header{position:sticky;top:0;z-index:2;background:#10182aee;backdrop-filter:blur(12px);padding:14px 22px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;border-bottom:1px solid #26334a}
h1{font-size:19px;margin:0;margin-right:auto}.status{color:#8fa1bc;min-width:110px}input,select,button{border:1px solid #34435f;border-radius:8px;background:#111a2d;color:#e7edf7;padding:9px 11px}.search{width:min(320px,32vw)}button{cursor:pointer}.control{display:flex;gap:6px;align-items:center;color:#93a4be;white-space:nowrap}.control input{accent-color:#7868ff}.auto{padding:8px 5px}main{padding:18px;overflow:auto}table{width:100%;border-collapse:collapse;background:#10182a;border-radius:12px;overflow:hidden}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #202d43;vertical-align:top}th{color:#93a4be;font-size:12px;text-transform:uppercase;letter-spacing:.05em}.request{max-width:520px;white-space:pre-wrap;word-break:break-word;color:#cdd8e8}.domain{font-weight:650}.muted{color:#8292ab}.file{display:inline-block;margin:2px 5px 2px 0;color:#9bb8ff}.details{color:#bcb2ff}.device{color:#91d7ff}.actions{display:flex;gap:6px;flex-wrap:wrap}.pager{display:flex;justify-content:center;align-items:center;gap:12px;margin:16px}.pager button:disabled{opacity:.4;cursor:default}dialog{width:min(920px,calc(100% - 32px));max-height:86vh;border:1px solid #35435e;border-radius:14px;background:#0e1728;color:#e7edf7;padding:0}dialog::backdrop{background:#000a}.modal-head{position:sticky;top:0;background:#121d31;padding:14px 18px;display:flex;align-items:center;border-bottom:1px solid #2b3952}.modal-head h2{font-size:17px;margin:0 auto 0 0}.modal-body{padding:18px;overflow:auto}.device-grid{display:grid;grid-template-columns:max-content 1fr;gap:12px 22px;margin:0}.device-grid dt{color:#8292ab}.device-grid dd{margin:0;font:600 14px ui-monospace,monospace}.hint{margin-top:18px;color:#8292ab;line-height:1.45}pre{white-space:pre-wrap;word-break:break-word;background:#09101d;border:1px solid #26344d;border-radius:9px;padding:12px}.files{margin:12px 0}.empty{text-align:center;padding:40px;color:#889ab4}@media(max-width:900px){th:nth-child(1),td:nth-child(1),th:nth-child(3),td:nth-child(3){display:none}header{align-items:stretch}.search{width:100%;order:3}}</style></head>
<body><header><h1>AI Proxy Analyzer</h1><span class="status" id="status">Загрузка…</span><input class="search" id="search" placeholder="Домен, IP или текст"><label class="control">Период<select id="period"><option value="1h">1 час</option><option value="6h">6 часов</option><option value="24h" selected>24 часа</option><option value="7d">7 дней</option><option value="30d">30 дней</option><option value="all">Всё</option></select></label><label class="control">На странице<select id="pageSize"><option value="20">20</option><option value="30" selected>30</option></select></label><label class="control auto"><input type="checkbox" id="autoRefresh" checked>Авто</label><select id="refreshInterval" title="Интервал автообновления"><option value="5">5 с</option><option value="15" selected>15 с</option><option value="30">30 с</option><option value="60">60 с</option></select><button id="refresh">Обновить</button><button id="logout">Выйти</button></header>
<main><table><thead><tr><th>Время</th><th>Домен</th><th>IP устройства</th><th>Запрос</th><th>Файлы</th><th></th></tr></thead><tbody id="rows"></tbody></table><div class="pager"><button id="previous">← Назад</button><span id="pageInfo">Страница 1 из 1</span><button id="next">Вперёд →</button></div></main>
<dialog id="detail"><div class="modal-head"><h2 id="detailTitle">Подробности</h2><button id="close">Закрыть</button></div><div class="modal-body"><h3>Текст запроса</h3><pre id="fullText"></pre><h3>Файлы</h3><div class="files" id="fullFiles"></div><h3>Полное событие</h3><pre id="raw"></pre></div></dialog>
<dialog id="deviceDetail"><div class="modal-head"><h2>Информация об устройстве</h2><button id="deviceClose">Закрыть</button></div><div class="modal-body"><dl class="device-grid"><dt>IP-адрес</dt><dd id="deviceIp">—</dd><dt>MAC-адрес</dt><dd id="deviceMac">—</dd><dt>Имя пользователя</dt><dd id="deviceUser">—</dd></dl><div class="hint" id="deviceHint"></div></div></dialog>
<script>
const rows=document.querySelector('#rows'),statusEl=document.querySelector('#status'),search=document.querySelector('#search'),periodEl=document.querySelector('#period'),pageSizeEl=document.querySelector('#pageSize'),autoEl=document.querySelector('#autoRefresh'),intervalEl=document.querySelector('#refreshInterval'),pageInfo=document.querySelector('#pageInfo'),previous=document.querySelector('#previous'),next=document.querySelector('#next');let data=[],currentPage=1,totalPages=1,refreshTimer=null,searchTimer=null,loading=false,reloadPending=false;
function el(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n}
function fileLinks(file){const box=el('span');const label=file.name||'файл';if(file.available){const view=el('a','просмотр','file');view.href=file.view_url;view.target='_blank';view.rel='noopener';const down=el('a','скачать','file');down.href=file.download_url;box.append(el('span',label+' — ','muted'),view,down)}else box.append(el('span',label+' (оригинал не сохранён)','muted'));return box}
function render(){rows.replaceChildren();for(const item of data){const tr=document.createElement('tr');tr.append(el('td',new Date(item.event_time).toLocaleString(),'muted'),el('td',item.domain||'—','domain'),el('td',item.device_ip||'—'),el('td',(item.request_text||'—').slice(0,500),'request'));const files=el('td');for(const f of item.files)files.append(fileLinks(f),document.createElement('br'));tr.append(files);const cell=el('td',undefined,'actions');const device=el('button','Устройство','device');device.onclick=()=>showDevice(item);const btn=el('button','Полностью','details');btn.onclick=()=>show(item.id);cell.append(device,btn);tr.append(cell);rows.append(tr)}if(!data.length){const tr=el('tr');const td=el('td','Нет подходящих запросов','empty');td.colSpan=6;tr.append(td);rows.append(tr)}}
function schedule(){if(refreshTimer)clearTimeout(refreshTimer);refreshTimer=null;if(autoEl.checked)refreshTimer=setTimeout(()=>load(),Number(intervalEl.value)*1000)}
async function load(){if(loading){reloadPending=true;return}if(refreshTimer)clearTimeout(refreshTimer);refreshTimer=null;loading=true;statusEl.textContent='Загрузка…';try{const query=new URLSearchParams({page:String(currentPage),page_size:pageSizeEl.value,period:periodEl.value,search:search.value.trim()});const r=await fetch('/api/requests?'+query.toString(),{cache:'no-store'});if(r.status===401){location='/login';return}if(!r.ok)throw new Error('API HTTP '+r.status);const payload=await r.json();data=Array.isArray(payload.requests)?payload.requests:[];currentPage=payload.pagination.page;totalPages=payload.pagination.total_pages;statusEl.textContent=(payload.search?'Найдено: ':'Всего: ')+payload.pagination.total;pageInfo.textContent='Страница '+currentPage+' из '+totalPages;previous.disabled=currentPage<=1;next.disabled=currentPage>=totalPages;render()}catch(error){statusEl.textContent='Ошибка API';rows.replaceChildren();const tr=el('tr');const td=el('td','Не удалось загрузить данные. Проверьте журнал контейнера.','empty');td.colSpan=6;tr.append(td);rows.append(tr);console.error(error)}finally{loading=false;if(reloadPending){reloadPending=false;load()}else schedule()}}
async function show(id){try{const r=await fetch('/api/requests/'+encodeURIComponent(id),{cache:'no-store'});if(!r.ok)throw new Error('API HTTP '+r.status);const item=await r.json();document.querySelector('#detailTitle').textContent=(item.root.domain||'Запрос')+' · '+(item.root.device_ip||'IP неизвестен');document.querySelector('#fullText').textContent=item.prompts.map(x=>x.masked_evidence).filter(Boolean).join('\\n')||'Текстовый ввод отсутствует';const files=document.querySelector('#fullFiles');files.replaceChildren();for(const f of item.files)files.append(fileLinks(f),el('pre',f.extracted_text||'Извлечённый текст отсутствует'));document.querySelector('#raw').textContent=JSON.stringify(item,null,2);document.querySelector('#detail').showModal()}catch(error){statusEl.textContent='Ошибка API';console.error(error)}}
function showDevice(item){document.querySelector('#deviceIp').textContent=item.device_ip||'не определён';document.querySelector('#deviceMac').textContent=item.device_mac||'не определён';document.querySelector('#deviceUser').textContent=item.user_name||'не определено';document.querySelector('#deviceHint').textContent=item.device_mac?'MAC получен из ARP-таблицы прокси-сервера.':'MAC доступен только для клиента в одном L2-сегменте с прокси и при наличии актуальной ARP-записи. Имя пользователя появляется только при настроенной аутентификации Squid.';document.querySelector('#deviceDetail').showModal()}
search.oninput=()=>{if(searchTimer)clearTimeout(searchTimer);searchTimer=setTimeout(()=>{currentPage=1;load()},300)};periodEl.onchange=()=>{currentPage=1;load()};pageSizeEl.onchange=()=>{currentPage=1;load()};autoEl.onchange=schedule;intervalEl.onchange=schedule;previous.onclick=()=>{if(currentPage>1){currentPage--;load()}};next.onclick=()=>{if(currentPage<totalPages){currentPage++;load()}};document.querySelector('#refresh').onclick=load;document.querySelector('#close').onclick=()=>document.querySelector('#detail').close();document.querySelector('#deviceClose').onclick=()=>document.querySelector('#deviceDetail').close();document.querySelector('#logout').onclick=()=>location='/logout';load();
</script></body></html>"""


class SessionStore:
    def __init__(self, timeout: int):
        self.timeout = timeout
        self.values: dict[str, float] = {}
        self.lock = threading.Lock()

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.values[token] = time.time() + self.timeout
        return token

    def valid(self, token: str | None) -> bool:
        if not token:
            return False
        now = time.time()
        with self.lock:
            expiry = self.values.get(token, 0)
            if expiry <= now:
                self.values.pop(token, None)
                return False
            self.values[token] = now + self.timeout
            return True

    def remove(self, token: str | None) -> None:
        if token:
            with self.lock:
                self.values.pop(token, None)


class EventRepository:
    def __init__(self, config: dict, file_store):
        self.path = Path(config["logging"]["path"])
        self.backups = config["logging"]["backups"]
        self.maximum = config["web"]["max_scan_events"]
        self.file_store = file_store
        self._base_hidden_domains = [
            re.compile(item, re.I) for item in config["web"]["hidden_domain_regex"]
        ]
        hidden_file = config["web"].get("hidden_domains_file")
        self._hidden_domains_file = Path(hidden_file) if hidden_file else None
        self._hidden_domains_mtime: int | None = None
        self._hidden_domains = list(self._base_hidden_domains)
        self._reload_hidden_domains(force=True)

    @staticmethod
    def _hidden_domain_pattern(value: str) -> re.Pattern:
        if value.startswith("re:"):
            return re.compile(value[3:], re.I)
        if value.startswith("*."):
            suffix = re.escape(value[2:].strip().rstrip("."))
            return re.compile(rf"(?:^|.*\.){suffix}$", re.I)
        return re.compile(rf"^{re.escape(value.strip().rstrip('.'))}$", re.I)

    def _reload_hidden_domains(self, force: bool = False) -> None:
        path = self._hidden_domains_file
        try:
            mtime = path.stat().st_mtime_ns if path else None
        except OSError:
            mtime = None
        if not force and mtime == self._hidden_domains_mtime:
            return
        patterns = list(self._base_hidden_domains)
        if path and mtime is not None:
            try:
                for raw in path.read_text(encoding="utf-8").splitlines():
                    value = raw.partition("#")[0].strip()
                    if value:
                        patterns.append(self._hidden_domain_pattern(value))
            except (OSError, UnicodeError, re.error):
                patterns = list(self._base_hidden_domains)
        self._hidden_domains = patterns
        self._hidden_domains_mtime = mtime

    def _hidden_domain(self, domain: object) -> bool:
        self._reload_hidden_domains()
        value = str(domain or "").rstrip(".")
        return (bool(STATIC_ASSET_DOMAIN.fullmatch(value)) or
                any(pattern.fullmatch(value) for pattern in self._hidden_domains))

    def _events(self) -> list[dict]:
        events: deque[dict] = deque(maxlen=self.maximum)
        paths = [self.path.with_name(f"{self.path.name}.{number}")
                 for number in range(self.backups, 0, -1)] + [self.path]
        for path in paths:
            if not path.exists():
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as source:
                    for line in source:
                        try:
                            value = json.loads(line)
                        except (json.JSONDecodeError, UnicodeError):
                            continue
                        if isinstance(value, dict):
                            events.append(value)
            except OSError:
                continue
        return list(events)

    def _file(self, event: dict) -> dict:
        identifier = event.get("stored_file_id")
        available = bool(
            event.get("stored_file_available") and identifier and
            self.file_store.exists(identifier))
        return {
            "event_id": event.get("event_id"), "id": identifier,
            "name": event.get("file_name"), "size": event.get("file_size"),
            "mime": event.get("mime"), "available": available,
            "reason": event.get("stored_file_reason"),
            "extracted_text": event.get("file_content"),
            "view_url": f"/api/files/{identifier}/view" if available else None,
            "download_url": f"/api/files/{identifier}/download" if available else None,
        }

    @staticmethod
    def _event_timestamp(value: str | None) -> float:
        if not value:
            return 0
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except (ValueError, TypeError):
            return 0

    @staticmethod
    def _normalized(value: object) -> str:
        return "".join(character for character in str(value or "").casefold()
                       if character.isalnum())

    @classmethod
    def _visible_prompt(cls, event: dict) -> bool:
        if event.get("object_type") != "prompt" or not event.get("masked_evidence"):
            return False
        method = str(event.get("detection_method") or "").casefold()
        field = cls._normalized(event.get("multipart_field"))
        if "heuristic" in method and field in HIDDEN_HEURISTIC_FIELDS:
            return False
        value = str(event.get("masked_evidence") or "").strip()
        if "heuristic" in method and (
                value.casefold() in HEURISTIC_NOISE_VALUES or
                API_OR_ASSET_PATH.match(value) or
                BASE64_OR_TOKEN.fullmatch(value) or
                SHORT_MACHINE_TOKEN.fullmatch(value) or
                SCREEN_DIMENSION.fullmatch(value)):
            return False
        if "opaque_utf8_heuristic" in method:
            if not value:
                return False
            letters = sum(character.isalpha() for character in value)
            punctuation = sum(
                not character.isalnum() and not character.isspace() for character in value)
            human_shape = (
                any(character.isspace() for character in value) or
                (len(value) >= 4 and value.isalpha() and
                 any(ord(character) > 127 for character in value))
            )
            if (not human_shape or letters < 3 or letters / len(value) < 0.45 or
                    punctuation / len(value) > 0.2):
                return False
        return True

    @classmethod
    def _prompt_score(cls, event: dict) -> float:
        value = str(event.get("masked_evidence") or "").strip()
        field = cls._normalized(event.get("multipart_field"))
        method = str(event.get("detection_method") or "").casefold()
        score = float(event.get("confidence") or 0) * 10
        if field in SEARCH_PROMPT_FIELDS:
            score += 20
        if "url_query_known_field" in method:
            score += 30
        elif "known_field" in method or "user_content" in method:
            score += 10
        if re.search(r"[^\x00-\x7f]", value):
            score += 8
        if any(character.isspace() for character in value):
            score += 4
        if value.casefold() in {"chrome.ob", "default", "utf-8", "unknown"}:
            score -= 50
        if len(value) >= 24 and MACHINE_TOKEN.fullmatch(value):
            score -= 20
        elif SHORT_MACHINE_TOKEN.fullmatch(value):
            score -= 20
        elif MACHINE_TOKEN.fullmatch(value) and any(mark in value for mark in "._/"):
            score -= 10
        return score

    @staticmethod
    def _search_domain_group(domain: object) -> str | None:
        value = str(domain or "")
        if GOOGLE_DOMAIN.fullmatch(value):
            return "google"
        if YANDEX_DOMAIN.fullmatch(value):
            return "yandex"
        return None

    @classmethod
    def _visible_prompts(cls, root: dict, related: list[dict]) -> list[dict]:
        prompts = [item for item in related if cls._visible_prompt(item)]
        prompts = [item for item in prompts if not cls._service_heuristic_noise(root, item)]
        if not prompts:
            return []
        if root.get("ai_service_category") == "uncatalogued":
            prompts = [item for item in prompts if
                       str(item.get("masked_evidence") or "").strip().casefold()
                       not in UNCATALOGUED_NOISE_VALUES]
            if not prompts:
                return []
        telemetry_material = "\n".join(str(value or "") for value in (
            root.get("url"), root.get("request_body"),
            *(item.get("masked_evidence") for item in prompts),
        ))
        if TELEMETRY_HINT.search(telemetry_material):
            prompts = [item for item in prompts if
                       "heuristic" not in str(item.get("detection_method") or "").casefold()]
        if (root.get("ai_service_id") in SEARCH_SERVICE_IDS | {"arena", "yandex-alice"} or
                cls._search_domain_group(root.get("domain"))) and prompts:
            return [max(prompts, key=cls._prompt_score)]
        return prompts

    @classmethod
    def _service_heuristic_noise(cls, root: dict, event: dict) -> bool:
        method = str(event.get("detection_method") or "").casefold()
        if "heuristic" not in method:
            return False
        value = str(event.get("masked_evidence") or "").strip()
        folded = value.casefold()
        domain = str(root.get("domain") or "")
        service = str(root.get("ai_service_id") or "")
        if service == "arena" or ARENA_DOMAIN.fullmatch(domain):
            return bool(
                folded in ARENA_HEURISTIC_NOISE_VALUES or
                MIXED_CASE_MACHINE_TOKEN.fullmatch(value) or
                (len(value) >= 80 and len(CSS_MACHINE_MARKER.findall(value)) >= 4)
            )
        if service == "qwen" or QWEN_DOMAIN.fullmatch(domain):
            return bool(
                folded in QWEN_HEURISTIC_NOISE_VALUES or
                QWEN_MODEL_VALUE.fullmatch(value) or
                HOSTNAME_VALUE.fullmatch(value)
            )
        return False

    @classmethod
    def _incremental_query_key(cls, root: dict, prompts: list[dict],
                               files: list[dict]) -> tuple[str, str, str] | None:
        if files or not prompts:
            return None
        service = root.get("ai_service_id")
        group = cls._search_domain_group(root.get("domain"))
        is_query_prompt = any(
            "url_query" in str(prompt.get("detection_method") or "").casefold() or
            cls._normalized(prompt.get("multipart_field")) in SEARCH_PROMPT_FIELDS
            for prompt in prompts
        )
        if service not in SEARCH_SERVICE_IDS and not (group and is_query_prompt):
            return None
        return (str(root.get("device_ip") or ""), group or str(service), "search")

    @classmethod
    def _collapse_incremental_queries(cls, items: list[dict]) -> list[dict]:
        """Debounce search-as-you-type rows for the dashboard only.

        The JSONL audit log is intentionally left untouched.  Items arrive newest
        first, so processing them chronologically lets the last value replace the
        earlier keystroke prefixes in the same short burst.
        """
        collapsed: list[dict] = []
        active: dict[tuple[str, str, str], tuple[int, float]] = {}
        for item in reversed(items):
            key = item.get("_incremental_query_key")
            timestamp = cls._event_timestamp(item.get("event_time"))
            previous = active.get(key) if key else None
            if previous is not None:
                index, previous_timestamp = previous
                if 0 <= timestamp - previous_timestamp <= INCREMENTAL_QUERY_SECONDS:
                    collapsed[index] = item
                    active[key] = (index, timestamp)
                    continue
            collapsed.append(item)
            if key:
                active[key] = (len(collapsed) - 1, timestamp)
        result = list(reversed(collapsed))
        for item in result:
            item.pop("_incremental_query_key", None)
        return result

    def requests(self, page: int, page_size: int, period: str, search: str = "") -> dict:
        events = self._events()
        seconds = PERIOD_SECONDS.get(period, PERIOD_SECONDS["24h"])
        cutoff = time.time() - seconds if seconds is not None else None
        needle = search.strip().casefold()
        children: dict[str, list[dict]] = {}
        for event in events:
            correlation = event.get("correlation_id")
            if correlation:
                children.setdefault(correlation, []).append(event)
        result = []
        for root in reversed(events):
            if root.get("object_type") != "request":
                continue
            if self._hidden_domain(root.get("domain")):
                continue
            if cutoff is not None and self._event_timestamp(root.get("event_time")) < cutoff:
                continue
            related = children.get(root.get("event_id"), [])
            prompt_events = self._visible_prompts(root, related)
            prompts = [item.get("masked_evidence") for item in prompt_events]
            files = [self._file(item) for item in related if item.get("object_type") == "file"]
            request_text = "\n".join(prompts)
            if not request_text and not files:
                continue
            result.append({
                "id": root.get("event_id"), "event_time": root.get("event_time"),
                "domain": root.get("domain"), "device_ip": root.get("device_ip"),
                "device_mac": root.get("device_mac"),
                "user_name": root.get("user_name"),
                "http_method": root.get("http_method"),
                "request_text": request_text,
                "files": files,
                "_incremental_query_key": self._incremental_query_key(
                    root, prompt_events, files),
            })
        result = self._collapse_incremental_queries(result)
        if needle:
            result = [item for item in result if any(
                needle in str(value or "").casefold() for value in (
                    item.get("domain"), item.get("device_ip"), item.get("device_mac"),
                    item.get("user_name"), item.get("http_method"),
                    item.get("request_text"),
                    *(file.get("name") for file in item.get("files", [])),
                ))]
        total = len(result)
        total_pages = max(1, (total + page_size - 1) // page_size)
        page = min(max(1, page), total_pages)
        start = (page - 1) * page_size
        return {
            "requests": result[start:start + page_size],
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total": total,
                "total_pages": total_pages,
            },
            "period": period if period in PERIOD_SECONDS else "24h",
            "search": search.strip(),
        }

    def request(self, identifier: str) -> dict | None:
        events = self._events()
        root = next((item for item in events if item.get("event_id") == identifier and
                     item.get("object_type") == "request"), None)
        if not root:
            return None
        if self._hidden_domain(root.get("domain")):
            return None
        related = [item for item in events if item.get("correlation_id") == identifier]
        prompts = self._visible_prompts(root, related)
        files = [self._file(item) for item in related if item.get("object_type") == "file"]
        return {"root": root, "prompts": prompts, "files": files, "events": [root] + related}

    def file(self, identifier: str) -> dict | None:
        for event in reversed(self._events()):
            if event.get("object_type") == "file" and event.get("stored_file_id") == identifier:
                return self._file(event)
        return None


class WebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class WebHandler(BaseHTTPRequestHandler):
    server_version = "AIProxyWeb/1.0"

    def log_message(self, format, *args):
        print(f"WEB {self.client_address[0]} {format % args}", flush=True)

    def _security_headers(self, content_type: str) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")

    def _send(self, code: int, body: bytes, content_type: str = "text/plain; charset=utf-8",
              extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        self._security_headers(content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra or []:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, value) -> None:
        self._send(code, json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(),
                   "application/json; charset=utf-8")

    def _cookie(self) -> str | None:
        for item in self.headers.get("Cookie", "").split(";"):
            name, _, value = item.strip().partition("=")
            if name == "ai_proxy_session":
                return value
        return None

    def _basic(self) -> bool:
        value = self.headers.get("Authorization", "")
        if not value.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(value[6:], validate=True).decode("utf-8")
            username, password = raw.split(":", 1)
        except (binascii.Error, ValueError, UnicodeError):
            return False
        web = self.server.config["web"]
        return hmac.compare_digest(username, web["username"]) and hmac.compare_digest(password, web["password"])

    def _authorized(self) -> bool:
        return self.server.sessions.valid(self._cookie()) or self._basic()

    def _require_auth(self, api: bool = False) -> bool:
        if self._authorized():
            return True
        if api:
            self._send(401, b'{"error":"authentication_required"}', "application/json; charset=utf-8",
                       [("WWW-Authenticate", 'Basic realm="AI Proxy Analyzer"')])
        else:
            self.send_response(303)
            self.send_header("Location", "/login")
            self.end_headers()
        return False

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/login":
            self._send(200, LOGIN_HTML.replace("__ERROR__", "").encode(), "text/html; charset=utf-8")
            return
        if path == "/logout":
            self.server.sessions.remove(self._cookie())
            self.send_response(303)
            self.send_header("Set-Cookie", "ai_proxy_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
            self.send_header("Location", "/login")
            self.end_headers()
            return
        if path == "/":
            if self._require_auth():
                self._send(200, DASHBOARD_HTML.encode(), "text/html; charset=utf-8")
            return
        if path == "/api/requests":
            if not self._require_auth(api=True):
                return
            query = parse_qs(parsed.query)
            try:
                page = max(1, int(query.get("page", ["1"])[0]))
            except ValueError:
                page = 1
            try:
                requested_size = query.get("page_size", query.get("limit", ["30"]))[0]
                page_size = int(requested_size)
            except ValueError:
                page_size = 30
            page_size = 20 if page_size <= 20 else 30
            period = query.get("period", ["24h"])[0]
            search = query.get("search", [""])[0].strip()[:256]
            self._json(
                200, self.server.repository.requests(page, page_size, period, search))
            return
        match = re.fullmatch(r"/api/requests/([a-f0-9-]{36})", path)
        if match:
            if not self._require_auth(api=True):
                return
            value = self.server.repository.request(match.group(1))
            self._json(200, value) if value else self._json(404, {"error": "not_found"})
            return
        match = re.fullmatch(r"/api/files/([a-f0-9]{64})/(download|view)", path)
        if match:
            if not self._require_auth(api=True):
                return
            self._file(match.group(1), match.group(2))
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self):
        if urlsplit(self.path).path != "/login":
            self._json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 8192:
            self._send(400, b"Invalid request")
            return
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        web = self.server.config["web"]
        if not (hmac.compare_digest(username, web["username"]) and
                hmac.compare_digest(password, web["password"])):
            body = LOGIN_HTML.replace("__ERROR__", "Неверный логин или пароль").encode()
            self._send(401, body, "text/html; charset=utf-8")
            return
        token = self.server.sessions.create()
        secure = "; Secure" if self.server.using_tls else ""
        self.send_response(303)
        self.send_header("Set-Cookie", f"ai_proxy_session={token}; Path=/; HttpOnly; SameSite=Strict{secure}")
        self.send_header("Location", "/")
        self.end_headers()

    def _file(self, identifier: str, mode: str) -> None:
        metadata = self.server.repository.file(identifier)
        if not metadata or not metadata["available"]:
            self._json(404, {"error": "file_not_found"})
            return
        if mode == "view" and metadata.get("mime") != "application/pdf":
            text = metadata.get("extracted_text")
            if text is None:
                self._json(415, {"error": "preview_unavailable"})
                return
            self._send(200, text.encode("utf-8"), "text/plain; charset=utf-8")
            return
        try:
            source, size = self.server.repository.file_store.open(identifier)
        except (FileNotFoundError, OSError):
            self._json(404, {"error": "file_expired_or_missing"})
            return
        name = (metadata.get("name") or "download.bin").replace("\r", "_").replace("\n", "_")
        fallback = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120] or "download.bin"
        disposition = "inline" if mode == "view" else "attachment"
        try:
            self.send_response(200)
            content_type = "application/pdf" if mode == "view" else "application/octet-stream"
            self._security_headers(content_type)
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f"{disposition}; filename=\"{fallback}\"; filename*=UTF-8''{quote(name)}")
            self.end_headers()
            while True:
                chunk = source.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        finally:
            source.close()


def create_web_server(config: dict, file_store) -> WebServer:
    web = config["web"]
    server = WebServer((web["host"], web["port"]), WebHandler)
    server.config = config
    server.repository = EventRepository(config, file_store)
    server.sessions = SessionStore(web["session_timeout_seconds"])
    server.using_tls = bool(web["tls"]["enabled"])
    if server.using_tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(web["tls"]["cert_file"], web["tls"]["key_file"])
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
