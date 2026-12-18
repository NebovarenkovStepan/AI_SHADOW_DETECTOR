# Squid AI Traffic Analyzer

Отдельное пошаговое руководство для тестового стенда и управляемой GPO-сети:
[docs/DEPLOYMENT_GUIDE_RU.md](docs/DEPLOYMENT_GUIDE_RU.md).

Перенос готового image в VirtualBox без пересборки:
[docs/VIRTUALBOX_IMAGE_DEPLOY_RU.md](docs/VIRTUALBOX_IMAGE_DEPLOY_RU.md).

Самостоятельный переносимый ICAP-анализатор для Squid 6/7. Он получает от Squid уже
расшифрованные HTTP-запросы ко всем доменам, кроме явного bypass-списка, и журналирует ограниченное и маскированное
представление текстового тела, выделяет пользовательские промты и извлекает содержимое
загружаемых TXT, CSV, JSON, PDF и DOCX в события JSONL.

Проект работает только в режиме анализа:

- приложение всегда возвращает Squid `204 No Content` и не подменяет запрос;
- `action` во всех событиях равен `LOG`;
- ICAP в примере Squid настроен с `bypass=1`, поэтому отказ анализатора не блокирует трафик;
- файл `manual_block_domain_regex.txt` не подключён к Squid — блокировка возможна
  только после отдельного ручного решения администратора.

## Что находится в папке

- `Dockerfile` и `compose.yaml` — рекомендуемый запуск Python ICAP в контейнере;
- `src/` — ICAP-сервер и анализатор;
- `config.example.yaml` — каталог ИИ-сервисов и регулярки разрешённых доменов;
- `deployment/squid.conf.example` — фрагмент конфигурации Squid с плейсхолдерами;
- `deployment/bypass_domains.txt` — список доверенных доменов без TLS/ICAP-анализа;
- `deployment/*_domain_regex.txt` — ACL-регулярки для Squid;
- `schemas/` — автономная JSON Schema журнала;
- `scripts/` — экспорт ACL, создание лабораторного CA и инициализация ssl_db;
- `tests/` — синтетические тесты; пользовательских файлов в них нет.

По умолчанию исходные файлы пользователя не сохраняются. При явном включении
`stored_files.enabled` ограниченная копия загруженного файла помещается в защищённый
каталог с лимитом размера и сроком хранения и доступна только через авторизованный
read-only API. В JSONL всегда попадают хеш, метаданные и ограниченный/маскированный
извлечённый текст. Заголовки Authorization, Cookie и Proxy-Authorization анализатор
отбрасывает.

## Автоматическая первичная установка

Для Ubuntu/Debian готовый deployment-архив содержит установщик. Все параметры
приложения, Squid и установки задаются в одной копии YAML-шаблона:

```bash
mkdir ai-proxy-deploy-1.5.9
tar -xzf ai-proxy-deploy_1.5.9.tar.gz -C ai-proxy-deploy-1.5.9
cp ai-proxy-icap_1.5.9_linux-amd64.tar ai-proxy-deploy-1.5.9/
cd ai-proxy-deploy-1.5.9
cp config.example.yaml config.install.yaml
nano config.install.yaml
sudo bash ./install_server.sh ./config.install.yaml
```

Перед запуском обязательно замените `web.password` и проверьте секцию
`deployment`: `image_archive`, `lan_cidr`, `proxy_port`, путь к `certgen`, адрес UI
и административную сеть. Установщик ставит Squid/Docker, загружает готовый image,
создаёт отдельный лабораторный CA и `ssl_db`, разворачивает конфигурацию, проверяет
её и запускает службы. Он не меняет сеть VirtualBox, настройки proxy клиентов, GPO
или доверие к CA на клиентах — эти действия остаются отдельными и явными.

Скрипт рассчитан на первый сервер или осознанное повторное применение. Перед
повторным запуском сохраните `/etc/AI_Proxy` и `/etc/squid`: существующий CA
сохраняется, а изменяемый `squid.conf` получает резервную копию.

## Схема лабораторной сети на ВМ

Удобный полностью изолированный вариант:

1. Squid-ВМ: первый адаптер NAT для выхода в Интернет, второй — Internal Network
   `ai-lab`; рекомендуется DHCP reservation и DNS-имя `proxy.lab.local`.
2. Клиентская ВМ: адаптер Internal Network `ai-lab`, адрес, например
   `192.168.50.20/24`.
3. В браузере клиентской ВМ: HTTP- и HTTPS-прокси `proxy.lab.local:3128`.
4. Порт 3128 доступен только из `192.168.50.0/24`; порт ICAP 1344 слушает только
   `127.0.0.1` Squid-ВМ и наружу не открывается.

Для физических компьютеров вместо Internal Network используйте Bridged Adapter и
статический адрес из вашей LAN. NAT с пробросом порта подходит только для теста с
хостовой машины и не делает прокси доступным всей локальной сети.

## 1. Требования к Squid-ВМ

Рекомендуется Linux и Squid 6/7 с поддержкой OpenSSL, SSL Bump, ICAP и
`security_file_certgen`. Официальный Squid не выпускает Windows-бинарники. Squid 8
не подходит для этого шаблона: использованные SSL Bump/ICAP-директивы отсутствуют
в его актуальной документации.

Проверьте установленную сборку:

```bash
squid -v
command -v security_file_certgen || find /usr/lib -name security_file_certgen 2>/dev/null
```

На Ubuntu имя пакета обычно `squid-openssl`, но пакет и путь помощника зависят от
дистрибутива. Установку Squid вы выполняете самостоятельно.

## 2. Запуск анализатора через Docker

Скопируйте всю эту папку на Squid-ВМ, например в
`/opt/squid-ai-traffic-control`. Squid остаётся системной службой, а контейнер
использует host network и слушает только `127.0.0.1:1344`.

```bash
cd /opt/squid-ai-traffic-control
sudo install -d -o 10001 -g 10001 -m 0750 /etc/AI_Proxy/logs
sudo install -d -o 10001 -g proxy -m 2750 /etc/AI_Proxy/acl
sudo install -d -o 10001 -g 10001 -m 0700 /etc/AI_Proxy/files
sudo install -d -o root -g 10001 -m 0750 /etc/AI_Proxy/web-tls
sudo install -o root -g 10001 -m 0640 config.example.yaml /etc/AI_Proxy/config.yaml
sudoedit /etc/AI_Proxy/config.yaml

sudo docker compose build --pull
sudo docker compose up -d
sudo docker compose ps
```

В `/etc/AI_Proxy/config.yaml` обязательно укажите:

- `sensor_id` — уникальное имя этой ВМ;
- `logging.path: /etc/AI_Proxy/logs/ai_traffic_events.jsonl`;
- `logging.health_path: /etc/AI_Proxy/logs/health.json`;
- `catalog.services[].domain_regex` — регулярки всех кандидатных ИИ-доменов;
- `catalog.approved_domain_regex` — регулярки разрешённых ИИ-доменов для
  классификации; в режиме полного анализа они также передаются в ICAP;
- `request_body.*` — включение и максимальная длина журналируемого текстового тела;
- `stored_files.*` — сохранение оригиналов, лимит и срок хранения;
- `device_identity.*` — best-effort MAC по ARP-таблице для локальных IPv4-клиентов;
- `web.*` — адрес/порт UI, логин, пароль, сессия и необязательный TLS;
- лимиты `server.max_body_bytes` и `file_content.*` под допустимый размер файлов.

Регулярки проверяются как полное совпадение имени хоста и без учёта регистра.
При необходимости экспортируйте каталог в ACL-файлы для ручного аудита. Полный
режим Squid больше не использует эти файлы как фильтр ICAP:

```bash
sudo docker compose exec ai-proxy \
  python /app/scripts/export_domain_regex.py \
  --config /etc/AI_Proxy/config.yaml \
  --output /etc/AI_Proxy/acl
```

После правки `config.yaml` перезапустите контейнер:

```bash
sudo docker compose restart ai-proxy
sudo docker compose ps
sudo docker compose logs --tail=100 ai-proxy
sudo docker compose exec ai-proxy python /app/scripts/icap_smoke_test.py
```

Контейнер имеет встроенный ICAP healthcheck. Файлы приложения сохраняются на хосте:

```text
/etc/AI_Proxy/logs/ai_traffic_events.jsonl
/etc/AI_Proxy/logs/health.json
/etc/AI_Proxy/acl/candidate_ai_domain_regex.txt
/etc/AI_Proxy/acl/approved_ai_domain_regex.txt
```

## Web-интерфейс и API

UI выключен по умолчанию. Для изолированного стенда добавьте в
`/etc/AI_Proxy/config.yaml`:

```yaml
stored_files:
  enabled: true
  directory: /etc/AI_Proxy/files
  max_file_bytes: 104857600
  max_total_bytes: 536870912
  retention_days: 7

device_identity:
  arp_lookup_enabled: true
  arp_table_path: /proc/net/arp
  cache_ttl_seconds: 60

web:
  enabled: true
  host: 0.0.0.0
  port: 8080
  username: admin
  password: ЗАМЕНИТЕ_НА_ДЛИННЫЙ_УНИКАЛЬНЫЙ_ПАРОЛЬ
  session_timeout_seconds: 3600
  max_scan_events: 10000
  tls:
    enabled: false
    cert_file: null
    key_file: null
```

Защитите конфигурацию и перезапустите контейнер:

```bash
sudo chown root:10001 /etc/AI_Proxy/config.yaml
sudo chmod 0640 /etc/AI_Proxy/config.yaml
sudo docker compose up -d --force-recreate
```

Для текущего Host-only стенда разрешите UI только с административного ноутбука:

```bash
sudo ufw allow from 192.168.56.1 to any port 8080 proto tcp
```

Откройте `http://192.168.56.10:8080/`. Такой HTTP-вариант допустим только в
изолированном стенде: пароль и данные не шифруются. Для TLS создайте отдельный leaf
сертификат, не передавая CA key контейнеру:

```bash
sudo bash ./create_web_tls_cert.sh \
  /etc/squid/ai-traffic-control/ca \
  /etc/AI_Proxy/web-tls proxy.lab.local 192.168.56.10
```

Затем включите `web.tls`, укажите `/etc/AI_Proxy/web-tls/web.crt` и `web.key`,
выберите порт `8443` и открывайте `https://192.168.56.10:8443/`.

API только для чтения:

- `GET /api/requests?page=1&page_size=30&period=24h&search=текст` — глобальный поиск и краткий список;
- `GET /api/requests/{event_id}` — корневое и связанные события;
- `GET /api/files/{sha256}/view` — безопасный просмотр;
- `GET /api/files/{sha256}/download` — оригинал как attachment.

Главная страница показывает только запросы, где распознан пользовательский текст
или файл. Поиск выполняется на сервере по всем записям выбранного периода до
пагинации (домен, IP, метод, текст запроса и имя файла). Доступны периоды от часа до
всего журнала, 20/30 строк на странице, постраничная навигация и автообновление с
интервалом 5–60 секунд. Полный JSONL для анализируемых доменов при этом не урезается.

Кнопка `Устройство` показывает IP, MAC и имя пользователя. MAC определяется
best-effort по `/proc/net/arp` только для IPv4-клиента в одном L2-сегменте с
прокси; для клиента за маршрутизатором он остаётся `null`. Имя пользователя
появляется только при настроенной аутентификации Squid и передаётся через
`X-Authenticated-User`.

JSON-извлечение понимает стандартные `role: user` + `content`, массивы текстовых
частей OpenAI/Claude, `contents[].parts[].text` Gemini, прямые поля
`prompt/input/query/question`, а также `userMessage.content` Arena. На известных
ИИ- и prompt-эндпоинтах ограниченная эвристика также извлекает естественный текст
из полей с неизвестными именами; служебные ID, URL, секреты и контейнеры
`assistant/model/system/developer/tool` исключаются. Для эвристических событий
указываются пониженные `confidence` и отдельный `detection_method`.

Запросы Google Search / AI Mode и Яндекс Поиска / Нейро извлекаются также из URL
(`q`, `text` и похожие параметры). Follow-up тела в form/вложенном JSON и читаемые
UTF-8-фрагменты неизвестного бинарного формата обрабатываются best effort. Корневой
`url` остаётся очищенным от query-строки, поэтому текст не дублируется в URL журнала.
JSON, переданный как `text/plain`, сначала распознаётся как структура.

Для API поддерживается HTTP Basic с теми же учётными данными; браузер использует
HttpOnly-сессию. Не публикуйте UI в Интернет.

Обычный `docker run -p` не используйте: приложение намеренно слушает loopback, а
`network_mode: host` сохраняет безопасный адрес ICAP для системного Squid.

## 3. Лабораторный сертификат

SSL Bump требует локальный CA. Создавайте отдельный CA только для лаборатории:

```bash
sudo /opt/squid-ai-traffic-control/scripts/create_lab_ca.sh \
  --confirm-lab-ca /etc/squid/ai-traffic-control/ca
```

Закрытый `ai-lab-ca.key` остаётся только на Squid-ВМ. На клиентскую ВМ переносится
только `ai-lab-ca.crt` и устанавливается в доверенные корневые центры. Firefox
может использовать отдельное хранилище: импортируйте CA в Firefox либо включите
использование системных корней через корпоративную политику. Выполняйте это только
на устройствах, которыми вы управляете, и явно предупреждайте пользователей о
TLS-инспекции.

Создайте базу динамических сертификатов, подставив найденный путь помощника:

```bash
sudo /opt/squid-ai-traffic-control/scripts/init_ssl_db.sh \
  /usr/lib/squid/security_file_certgen /var/lib/squid/ssl_db
sudo chown -R proxy:proxy /var/lib/squid/ssl_db
```

Пользователь Squid (`proxy` в примере) зависит от дистрибутива.

## 4. Что заменить в `squid.conf.example`

Скопируйте файл в место, откуда ваша установка читает `squid.conf`, и замените:

| Плейсхолдер | Что указать |
|---|---|
| `__LAN_CIDR__` | сеть клиентов, например `192.168.50.0/24` |
| `__PROXY_PORT__` | порт explicit proxy, обычно `3128` |
| `__CA_CERT__` | абсолютный путь к `ai-lab-ca.crt` |
| `__CA_KEY__` | абсолютный путь к `ai-lab-ca.key` |
| `__CERTGEN__` | абсолютный путь к `security_file_certgen` |
| `__SSL_DB__` | каталог созданной ssl_db |
| `__BYPASS_ACL__` | скомпилированный ACL, обычно `/etc/AI_Proxy/acl/bypass_domain_regex.txt` |

Строка `http_port __PROXY_PORT__` не содержит IP: Squid слушает адреса, назначенные серверу
на момент запуска. Клиентам раздавайте DNS-имя proxy, а TCP/3128 обязательно
ограничьте `__LAN_CIDR__` в firewall. ICAP при этом остаётся на `127.0.0.1:1344`.

Ключевые строки интеграции полного анализа:

```squidconf
icap_service ai_reqmod reqmod_precache icap://127.0.0.1:1344/reqmod bypass=1 on-overload=bypass
adaptation_access ai_reqmod deny bypass_http
adaptation_access ai_reqmod allow all
```

`bypass=1` принципиален для режима «только анализ». Сначала всегда запускайте:

```bash
sudo squid -k parse
sudo docker compose restart ai-proxy
sudo systemctl restart squid
```

В firewall разрешите TCP/3128 только из `__LAN_CIDR__`. TCP/1344 не открывайте.
Прокси не должен быть доступен из Интернета.

При перегрузке и ошибке анализа приложение также возвращает разрешающий `204`, а
счётчик `errors` увеличивает в `health.json`. Документация Squid предупреждает, что
не все классы ICAP-ошибок обязательно обходятся даже при `bypass=1`; поэтому перед
вводом проверьте на стенде остановку процесса, timeout, повреждённый body и
переполнение соединений. Приложение само никогда не формирует HTTP 403.

## Домены без анализа содержимого

Домены, для которых расшифровка и анализ не нужны, добавляйте по одному в:

```text
/etc/AI_Proxy/bypass_domains.txt
```

Поддерживаются точное имя и маска всех поддоменов:

```text
updates.example.org
*.trusted.example.org
```

Точное имя не включает поддомены. Маска `*.trusted.example.org` включает и сам
`trusted.example.org`, и все его поддомены. Не указывайте схему, путь или порт.
Применить изменения без перезапуска Squid:

```bash
sudo bash /opt/ai-proxy-deploy/update_bypass_domains.sh \
  /etc/AI_Proxy/config.yaml
```

Скрипт сначала компилирует и проверяет список, затем выполняет `squid -k parse` и
только после успешной проверки — `squid -k reconfigure`. Для HTTPS Squid делает
`splice`, для HTTP не вызывает ICAP. Содержимое, промты и файлы таких доменов в
журнал анализатора не попадают; обычная строка метаданных остаётся в Squid
`access.log`/`ai_access.log`. Это отдельный список: `catalog.approved_domain_regex`
только классифицирует сервисы и не отключает анализ.

## Домены, скрытые только из панели

Служебные домены, которые не нужно показывать в веб-интерфейсе, добавляйте в:

```text
/etc/AI_Proxy/acl/dashboard_hidden_domains.txt
```

Поддерживаются точные домены, маски `*.example.org` и строки `re:<выражение>`.
Изменение подхватывается автоматически. Трафик продолжает анализироваться, а
исходные события сохраняются в JSONL — это не TLS/ICAP bypass.

## 5. Проверка

1. Настройте в браузере прокси Squid-ВМ и установите публичный лабораторный CA.
2. Откройте любой HTTPS-домен и убедитесь, что сертификат выдан лабораторным CA.
3. Отправьте тестовое текстовое/JSON-тело, промт и синтетические TXT/CSV/JSON/PDF/DOCX.
4. Проверьте:

```bash
sudo docker compose logs --tail=100 ai-proxy
sudo tail -f /etc/AI_Proxy/logs/ai_traffic_events.jsonl
sudo tail -f /var/log/squid/ai_access.log
```

`X-AI-Event-ID` связывает запись `ai_access.log` с корневым событием JSONL. IP
клиента приходит в `X-Client-IP`. Имя пользователя будет `null`, пока в Squid не
настроена аутентификация; установка агента на клиент для IP-атрибуции не нужна.

## Ручная блокировка

Приложение ничего не блокирует. После расследования администратор может вручную
добавить подтверждённую регулярку в `deployment/manual_block_domain_regex.txt` и
отдельно подключить её ACL `http_access deny` **до** `http_access allow localnet`.
В пример эта deny-строка намеренно не включена.

## Ограничения

- Видны только запросы, реально прошедшие через этот explicit proxy.
- Без доверия к лабораторному CA содержимое HTTPS не расшифровывается.
- Certificate pinning, ECH, VPN, прямой выход, собственные прокси и нестандартные
  приложения могут обойти или сломать инспекцию.
- После HTTP Upgrade содержимое WebSocket не является обычным HTTP body для
  `REQMOD`; такие промты могут не извлекаться.
- Промты извлекаются эвристически из URL query, JSON/form/multipart/text и читаемых
  фрагментов неизвестного тела. Агрессивные эвристики повышают полноту, но могут
  создавать ложные prompt-события с пониженным `confidence`.
- Полное TLS-дешифрование создаёт события для любого домена, увеличивает нагрузку и
  объём журнала и может нарушать работу certificate pinning. Используйте его только
  в управляемом контуре с документированной политикой хранения данных.
- Оригиналы файлов являются чувствительными данными. Ограничьте доступ к каталогу и
  UI, настройте срок хранения и резервное копирование только по утверждённой политике.
- PDF без текстового слоя (скан), защищённый PDF и неподдерживаемые форматы дают
  только метаданные. OCR не выполняется.
- Чтобы исключить обход в контролируемой сети, прямой TCP/80, TCP/443 и UDP/443
  ограничивают на шлюзе отдельно. Этот репозиторий таких правил не применяет.

Официальные справочные страницы: [SSL Bump](https://www.squid-cache.org/Doc/config/ssl_bump/),
[ICAP service](https://www.squid-cache.org/Doc/config/icap_service/),
[adaptation_access](https://www.squid-cache.org/Doc/config/adaptation_access/),
[Windows packages](https://wiki.squid-cache.org/SquidFaq/BinaryPackages).
