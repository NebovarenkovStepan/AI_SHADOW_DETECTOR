# Руководство по развёртыванию Squid AI Traffic Analyzer

Документ разделён на два независимых сценария:

1. тестовая сеть из трёх машин;
2. управляемая сеть Windows с Active Directory и GPO.

Приложение работает только в режиме анализа. Оно пишет `LOG`, не формирует HTTP 403
и при ошибке возвращает Squid разрешающий ICAP-ответ `204`. Ручной список блокировки
из проекта не подключён к Squid.

## Общая архитектура

```text
Управляемый браузер
  → explicit proxy Squid :3128
  → TLS-инспекция всех HTTPS-доменов, кроме явного bypass-списка
  → Python ICAP :127.0.0.1:1344 на том же сервере
  → JSONL: IP, домен, текстовое тело, prompt, метаданные и текст файла
  → исходный запрос без изменений отправляется сервису
```

Python-приложение устанавливается только на Squid-сервер. На клиентах нужны proxy
и публичный сертификат доверия. Закрытый ключ CA никогда не переносится на клиенты.

## Автоматический вариант для Ubuntu/Debian

В deployment-архиве версии 1.5.9 все начальные параметры собраны в одном YAML.
Распакуйте архив рядом с готовым Docker image, скопируйте шаблон и заполните его:

```bash
mkdir ai-proxy-deploy-1.5.9
tar -xzf ai-proxy-deploy_1.5.9.tar.gz -C ai-proxy-deploy-1.5.9
cp ai-proxy-icap_1.5.9_linux-amd64.tar ai-proxy-deploy-1.5.9/
cd ai-proxy-deploy-1.5.9
cp config.example.yaml config.install.yaml
nano config.install.yaml
sudo bash ./install_server.sh ./config.install.yaml
```

Секция `deployment` задаёт клиентскую/административную сеть, порт Squid, пути CA и
ssl_db, готовый image и список доменов без анализа. Остальные секции этого же файла
настраивают ICAP, хранение, UI, логин и пароль. Скрипт устанавливает пакеты,
генерирует конфигурации, выполняет проверки и запускает службы. Он намеренно не
меняет VirtualBox/VMware networking, GPO, proxy или хранилище сертификатов клиентов.
Ниже приведён полный ручной путь и детали каждого шага.

---

# Часть I. Тестовая сеть

## 1. Состав стенда

| Машина | Адрес | Назначение |
|---|---:|---|
| Linux Squid-сервер | DHCP reservation/DNS `proxy.lab.local` | Squid, CA и Python ICAP |
| Windows-клиент | `192.168.50.20/24` | Chrome/Edge, отправка тестовых файлов |
| Linux-клиент | `192.168.50.30/24` | Второй браузер и локальный тестовый endpoint |

Для VirtualBox/VMware:

- Squid-сервер: адаптер NAT для Интернета и адаптер Internal Network `ai-lab`;
- оба клиента: адаптер Internal Network `ai-lab`;
- IP forwarding на Squid-сервере не требуется — это explicit proxy;
- на клиентских внутренних интерфейсах шлюз можно не указывать.

Создайте в локальном DNS запись `proxy.lab.local`, указывающую на текущий адрес
сервера. Лучше закрепить адрес DHCP reservation: DNS-имя избавляет клиентов от
жёстко заданного IP, а reservation предотвращает неожиданные смены адреса сервера.

Проверьте, что клиенты видят `192.168.50.10`.

Windows:

```powershell
ping 192.168.50.10
```

Linux:

```bash
ping -c 3 192.168.50.10
```

## 2. Установка Squid-сервера

Команды ниже рассчитаны на Ubuntu 24.04. Пакет `squid-openssl` этой версии содержит
Squid 6.x; используемые SSL Bump и ICAP-директивы доступны в Squid 6 и 7. Шаблон не
предназначен для Squid 8.

```bash
sudo apt update
sudo apt install -y squid-openssl python3-venv openssl ca-certificates netcat-openbsd jq
sudo systemctl stop squid

squid -v
command -v security_file_certgen || find /usr/lib -name security_file_certgen 2>/dev/null
```

На Ubuntu помощник обычно расположен по адресу:

```text
/usr/lib/squid/security_file_certgen
```

## 3. Развёртывание приложения через Docker

С Windows:

```powershell
scp -r C:\Users\Unlovable\Desktop\ai_traffic\squid-ai-traffic-control `
  admin@192.168.50.10:/tmp/
```

На Squid-сервере:

```bash
sudo mv /tmp/squid-ai-traffic-control /opt/
sudo chown -R root:root /opt/squid-ai-traffic-control
sudo chmod -R a+rX /opt/squid-ai-traffic-control

cd /opt/squid-ai-traffic-control
docker --version
docker compose version

sudo install -d -o 10001 -g 10001 -m 0750 /etc/AI_Proxy/logs
sudo install -d -o 10001 -g proxy -m 2750 /etc/AI_Proxy/acl
sudo install -d -o 10001 -g 10001 -m 0700 /etc/AI_Proxy/files
sudo install -d -o root -g 10001 -m 0750 /etc/AI_Proxy/web-tls
sudo install -o root -g 10001 -m 0640 \
  config.example.yaml /etc/AI_Proxy/config.yaml
```

Если Docker Engine и Compose plugin ещё не установлены, установите их по официальной
инструкции Docker для вашего Linux-дистрибутива:
[Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/).
Контейнер запускается от UID/GID
`10001`, без Linux capabilities, с read-only root filesystem. В запись ему доступны
только bind-mounted каталоги `logs` и `acl`.

## 4. Настройка приложения

Откройте:

```bash
sudoedit /etc/AI_Proxy/config.yaml
```

Минимальные изменения:

```yaml
sensor_id: squid-lab-01

server:
  host: 127.0.0.1
  port: 1344

logging:
  path: /etc/AI_Proxy/logs/ai_traffic_events.jsonl
  health_path: /etc/AI_Proxy/logs/health.json
```

`server.host` должен оставаться `127.0.0.1`. ICAP не нужно публиковать в LAN.

Правила доменов:

```yaml
catalog:
  approved_domain_regex:
    - '^approved-ai\.example\.org$'

  services:
    - id: deepseek
      name: DeepSeek
      owner: security
      updated_at: "2026-11-12"
      domain_regex:
        - '(^|.*\.)deepseek\.com$'
```

- `services[].domain_regex` — известные ИИ-домены для классификации событий;
- `approved_domain_regex` — разрешённые ИИ-домены для метки `approved`;
- регулярки проверяются как полное совпадение и без учёта регистра;
- неизвестные домены тоже анализируются и получают категорию `uncatalogued`;
- действие во всех событиях остаётся `LOG`.

После каждого изменения правил экспортируйте ACL:

```bash
cd /opt/squid-ai-traffic-control
sudo docker compose build --pull
sudo docker compose up -d

sudo docker compose exec ai-proxy \
  python /app/scripts/export_domain_regex.py \
  --config /etc/AI_Proxy/config.yaml \
  --output /etc/AI_Proxy/acl
```

Проверка контейнера:

```bash
sudo docker compose ps
sudo docker compose logs --tail=100 ai-proxy
sudo docker inspect --format '{{json .State.Health}}' ai-proxy-icap | jq
sudo docker compose exec ai-proxy python /app/scripts/icap_smoke_test.py
```

Ожидается состояние `healthy`. Благодаря `network_mode: host` контейнер и системный
Squid используют общий loopback, поэтому ICAP остаётся на `127.0.0.1:1344`.
Публиковать 1344 через `ports:` не нужно.

После правки `/etc/AI_Proxy/config.yaml` выполните:

```bash
cd /opt/squid-ai-traffic-control
sudo docker compose restart ai-proxy
sudo docker compose exec ai-proxy \
  python /app/scripts/export_domain_regex.py \
  --config /etc/AI_Proxy/config.yaml \
  --output /etc/AI_Proxy/acl
sudo squid -k parse
sudo systemctl reload squid
```

## 5. Создание лабораторного CA

```bash
sudo /opt/squid-ai-traffic-control/scripts/create_lab_ca.sh \
  --confirm-lab-ca \
  /etc/squid/ai-traffic-control/ca

sudo chown -R root:proxy /etc/squid/ai-traffic-control
sudo chmod 0750 /etc/squid/ai-traffic-control/ca
sudo chmod 0640 /etc/squid/ai-traffic-control/ca/ai-lab-ca.key
sudo chmod 0644 /etc/squid/ai-traffic-control/ca/ai-lab-ca.crt
```

`ai-lab-ca.key` остаётся только на сервере. Клиентам передаётся исключительно
`ai-lab-ca.crt`.

Создайте базу динамических сертификатов:

```bash
sudo /opt/squid-ai-traffic-control/scripts/init_ssl_db.sh \
  /usr/lib/squid/security_file_certgen \
  /var/lib/squid/ssl_db
sudo chown -R proxy:proxy /var/lib/squid/ssl_db
```

## 6. Настройка Squid

```bash
sudo cp /etc/squid/squid.conf /etc/squid/squid.conf.original
sudo cp /opt/squid-ai-traffic-control/deployment/squid.conf.example \
  /etc/squid/squid.conf
sudoedit /etc/squid/squid.conf
```

Замените:

| Плейсхолдер | Тестовое значение |
|---|---|
| `__LAN_CIDR__` | `192.168.50.0/24` |
| `__PROXY_PORT__` | `3128` |
| `__CA_CERT__` | `/etc/squid/ai-traffic-control/ca/ai-lab-ca.crt` |
| `__CA_KEY__` | `/etc/squid/ai-traffic-control/ca/ai-lab-ca.key` |
| `__CERTGEN__` | `/usr/lib/squid/security_file_certgen` |
| `__SSL_DB__` | `/var/lib/squid/ssl_db` |
| `__BYPASS_ACL__` | `/etc/AI_Proxy/acl/bypass_domain_regex.txt` |

`http_port 3128` использует форму без IP и слушает адреса, назначенные Linux-хосту.
Это позволяет менять DHCP-адрес без генерации нового `squid.conf`, но firewall
должен разрешать 3128 только со стороны клиентской сети. `__LAN_CIDR__` намеренно
остаётся явным: автоматически доверять всем найденным интерфейсам небезопасно.

Создайте список исключений и скомпилируйте безопасный ACL:

```bash
sudo install -o root -g proxy -m 0640 \
  /opt/squid-ai-traffic-control/deployment/bypass_domains.txt \
  /etc/AI_Proxy/bypass_domains.txt
sudo python3 /opt/squid-ai-traffic-control/scripts/compile_bypass_domains.py \
  /etc/AI_Proxy/bypass_domains.txt \
  /etc/AI_Proxy/acl/bypass_domain_regex.txt
sudo chown root:proxy /etc/AI_Proxy/acl/bypass_domain_regex.txt
```

В `bypass_domains.txt` указываются только точные имена (`updates.example.org`) или
маски (`*.trusted.example.org`) без схемы/пути. HTTPS для этих доменов не
расшифровывается, HTTP не передаётся в ICAP; метаданные Squid остаются. После правки:

```bash
sudo bash /opt/squid-ai-traffic-control/scripts/update_bypass_domains.sh \
  /etc/AI_Proxy/config.yaml
```

Домены, которые нужно скрыть только из веб-панели, добавляются в
`/etc/AI_Proxy/acl/dashboard_hidden_domains.txt`. Этот список автоматически
перечитывается приложением и не отключает расшифровку, ICAP или JSONL-журнал.

Сохраните fail-open настройку и порядок bypass/allow:

```squidconf
icap_service ai_reqmod reqmod_precache icap://127.0.0.1:1344/reqmod bypass=1 on-overload=bypass
adaptation_access ai_reqmod deny bypass_http
adaptation_access ai_reqmod allow all
```

Проверьте конфигурацию:

```bash
sudo squid -k parse
```

Не перезапускайте Squid, пока parse не завершится без `FATAL`.

## 7. Запуск служб

```bash
cd /opt/squid-ai-traffic-control
sudo docker compose up -d
sudo systemctl enable --now squid

sudo docker compose ps
sudo systemctl status squid --no-pager
sudo ss -lntp | grep -E ':(1344|3128)'
```

Ожидаемые адреса:

```text
127.0.0.1:1344       Python ICAP
*:3128               Squid на адресах хоста
```

Проверка ICAP:

```bash
printf 'OPTIONS icap://127.0.0.1:1344/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n' |
  nc -N 127.0.0.1 1344
```

Ответ должен содержать `ICAP/1.0 200 OK`, `Preview: 4096` и `Allow: 204`.

Если используется UFW, сначала сохраните доступ SSH, а затем разрешите 3128 только
из тестовой сети. Порт 1344 наружу не открывайте.

```bash
sudo ufw allow from 192.168.50.0/24 to any port 3128 proto tcp
```

## 8. Windows-клиент

Скопируйте публичный CA:

```powershell
scp admin@192.168.50.10:/etc/squid/ai-traffic-control/ca/ai-lab-ca.crt C:\Temp\
certutil -addstore -user Root C:\Temp\ai-lab-ca.crt
```

Включите ручной proxy:

```text
Параметры → Сеть и Интернет → Прокси
Адрес: proxy.lab.local
Порт: 3128
```

Chrome и Edge используют системное хранилище Windows. Firefox может потребовать
отдельный импорт CA в `Settings → Privacy & Security → Certificates → Authorities`.

## 9. Linux-клиент

```bash
scp admin@192.168.50.10:/etc/squid/ai-traffic-control/ca/ai-lab-ca.crt /tmp/
sudo cp /tmp/ai-lab-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

В браузере укажите для HTTP и HTTPS proxy `proxy.lab.local:3128`. Для Firefox при
необходимости импортируйте CA в его собственное хранилище.

## 10. Детерминированная локальная проверка

На Linux-клиенте запустите временный endpoint:

```bash
python3 -m http.server 8080 --bind 0.0.0.0
```

На Squid-сервере добавьте в `/etc/hosts`:

```text
192.168.50.30 test-ai.lab
```

Добавьте в `catalog.services`:

```yaml
    - id: local-test
      name: Local test endpoint
      owner: lab
      updated_at: "2026-11-12"
      domain_regex:
        - '^test-ai\.lab$'
```

Для стенда добавьте порт 8080 в `Safe_ports` Squid:

```squidconf
acl Safe_ports port 80 443 8080
```

Повторите экспорт ACL, `squid -k parse`, затем:

```bash
cd /opt/squid-ai-traffic-control
sudo docker compose exec ai-proxy \
  python /app/scripts/export_domain_regex.py \
  --config /etc/AI_Proxy/config.yaml \
  --output /etc/AI_Proxy/acl
sudo squid -k parse
sudo systemctl reload squid
sudo docker compose restart ai-proxy
```

На Windows:

```powershell
New-Item -ItemType Directory C:\Temp -Force
Set-Content -Encoding UTF8 C:\Temp\hello.txt "Синтетический тестовый файл"

curl.exe --proxy http://proxy.lab.local:3128 `
  -H "Expect:" `
  -F "prompt=проверь тестовый файл" `
  -F "file=@C:\Temp\hello.txt;type=text/plain" `
  http://test-ai.lab:8080/upload
```

Ответ `501` от временного Python-сервера допустим: REQMOD уже получил тело запроса.

Проверьте журнал:

```bash
sudo jq -c '
  select(.object_type == "request" or .object_type == "prompt" or .object_type == "file") |
  {device_ip,domain,object_type,request_body,request_body_status,file_name,file_content,masked_evidence,action,classifications}
' /etc/AI_Proxy/logs/ai_traffic_events.jsonl
```

Ожидаются IP `192.168.50.20`, `action: LOG`, prompt и содержимое `hello.txt`.

Чтобы проверить разрешающую классификацию, добавьте `^test-ai\.lab$` в
`approved_domain_regex` и перезапустите контейнер. ICAP-события продолжат появляться,
но `ai_service_category` известного сервиса станет `approved`.

## 11. Проверка настоящего HTTPS

Откройте в браузере любой HTTPS-домен. Издателем сертификата должен стать
`AI Traffic Control LAB CA`. Если остался оригинальный издатель, проверьте proxy,
доверие к CA и правила SSL Bump.

Наличие HTTPS-соединения не гарантирует извлечение каждого prompt: сервис может
использовать другой API-домен, новый JSON-формат или WebSocket после Upgrade.
Неизвестный API-хост всё равно попадёт в журнал. Добавьте его в
`catalog.services[].domain_regex`, только если требуется классифицировать его как
конкретный ИИ-сервис.

## 12. Откат тестовой сети

1. Отключите proxy на клиентах.
2. Убедитесь, что браузеры работают напрямую.
3. Остановите службы:

```bash
cd /opt/squid-ai-traffic-control
sudo docker compose down
sudo systemctl disable --now squid
```

4. На Windows удалите только `AI Traffic Control LAB CA` через `certmgr.msc`.
5. На Linux удалите `/usr/local/share/ca-certificates/ai-lab-ca.crt` и запустите
   `sudo update-ca-certificates`.

Не удаляйте CA с клиентов, пока их HTTPS ещё направляется на TLS-inspection proxy.

---

# Часть II. Сеть под управлением Active Directory и GPO

## 1. Требования

- управляемые Windows-компьютеры в AD;
- пользователи без локальных административных прав;
- отдельная пилотная OU;
- минимум два Squid-узла для отказоустойчивости;
- внутренние DNS-имена, например `proxy1.corp.example` и `proxy2.corp.example`;
- HTTPS-сервер для PAC-файла;
- согласованный список TLS-inspection исключений;
- централизованный сбор и ограниченный срок хранения журналов.

Лабораторный самоподписанный CA не следует распространять на весь домен. Для
эксплуатации используйте отдельный inspection intermediate CA, подписанный
корпоративным Root CA. Root хранится автономно; online-ключ inspection CA находится
только на защищённых Squid-узлах.

## 2. Развёртывание Squid-узлов

На каждом узле одновременно работают:

```text
Squid :3128
Python ICAP :127.0.0.1:1344
```

На узлы синхронно доставляются:

- `/etc/AI_Proxy/config.yaml`;
- каталог и approved-регулярки классификации;
- версия приложения;
- публичная цепочка и защищённый ключ inspection CA;
- Docker image/Compose-файл и настройки журналирования.

Не выносите ICAP на общий сетевой сервер без отдельного проекта HA/TLS: локальный
loopback уменьшает задержку и область атаки.

Для сохранения реального IP клиента предпочтительнее PAC с прямым подключением к
Squid-узлам. TCP-балансировщик, завершающий соединение, может заменить IP клиента
своим адресом.

## 3. PAC-файл

Пример `https://proxy-config.corp.example/proxy.pac`:

```javascript
function FindProxyForURL(url, host) {
    if (isPlainHostName(host) || dnsDomainIs(host, ".corp.local")) {
        return "DIRECT";
    }

    return "PROXY proxy1.corp.example:3128; " +
           "PROXY proxy2.corp.example:3128; " +
           "DIRECT";
}
```

Последний `DIRECT` сохраняет доступ при отказе обоих proxy, но создаёт окно без
анализа. Если убрать `DIRECT`, охват станет строже, однако отказ обоих Squid заблокирует
браузерный трафик. Для заявленного режима «только анализ» обычно выбирают два proxy,
`DIRECT` последним и мониторинг факта отказа.

Не направляйте через PAC только известные ИИ-домены: в этом случае остальные сервисы
вообще не попадут в Squid. Для полного анализа направляйте весь веб-трафик через proxy
и учитывайте нагрузку, объём журнала, требования приватности и certificate pinning.

## 4. GPO для публичного CA

Создайте отдельную GPO, например `AI-TLS-Inspection-Pilot`, и привяжите её только к
пилотной OU.

Путь в редакторе GPO:

```text
Computer Configuration
→ Policies
→ Windows Settings
→ Security Settings
→ Public Key Policies
→ Trusted Root Certification Authorities
→ Import
```

Импортируйте только публичный `.cer/.crt`. Никогда не публикуйте через GPO `.key`,
`.pfx` или `.p12` с закрытым ключом.

Проверка на клиенте:

```powershell
gpupdate /force
certutil -store Root "AI Traffic Control"
```

Сертификат разворачивается в scope компьютера. Стандартный пользователь не может
удалить его из Local Machine Root; локальный администратор технически может.

## 5. Chrome и Edge через GPO

Загрузите актуальные Enterprise ADMX для Google Chrome и Microsoft Edge в Central
Store ADMX. В mandatory-разделе каждого браузера задайте:

```text
ProxyMode = pac_script
ProxyPacUrl = https://proxy-config.corp.example/proxy.pac
```

Не используйте Recommended policy: пользователь сможет её переопределить. Проверка:

```text
chrome://policy
edge://policy
```

Статус политик должен быть `OK`, scope — machine/mandatory. Открывать браузер руками
на каждом хосте не требуется: он прочитает полученные политики при запуске. Уже
запущенный браузер может потребовать перезапуск.

`netsh winhttp set proxy` не заменяет браузерные политики: WinHTTP и браузерный proxy
имеют разные области применения.

## 6. Firefox через GPO

Добавьте Firefox ADMX и задайте:

```text
Certificates:
  ImportEnterpriseRoots = Enabled

Proxy:
  Mode = autoConfig
  AutoConfigURL = https://proxy-config.corp.example/proxy.pac
  Locked = Enabled
```

`Locked` запрещает стандартному пользователю менять proxy через UI Firefox. Проверка:

```text
about:policies
```

При необходимости вместо `ImportEnterpriseRoots` используйте управляемую
`Certificates.Install` для конкретного публичного сертификата.

## 7. Применение без ручного открытия браузеров

GPO применяется при старте компьютера и во время фонового обновления. Для пилота:

```powershell
gpupdate /force
shutdown /r /t 0
```

Удалённая диагностика:

```powershell
gpresult /h C:\Windows\Temp\gpresult.html
certutil -store Root "AI Traffic Control"
```

Дополнительно проверяйте compliance средствами AD/Intune/EDR:

- присутствует публичный CA;
- применена нужная версия GPO;
- Chrome/Edge/Firefox имеют mandatory proxy policy;
- клиент обращается к ожидаемому Squid-узлу;
- в JSONL появляется ожидаемый `device_ip`.

## 8. Порядок массового ввода

1. Разверните два Squid-узла и мониторинг.
2. Разверните приложение и проверьте `bypass=1 on-overload=bypass`.
3. Опубликуйте новый публичный CA только в пилотную OU.
4. Подтвердите получение CA всеми пилотными компьютерами.
5. Только после этого включите PAC/browser policies.
6. Проверьте Chrome, Edge, Firefox, PDF/DOCX upload и prompt.
7. Проверьте остановку ICAP: браузинг должен продолжаться.
8. Проверьте отказ `proxy1`: должен использоваться `proxy2`.
9. Проверьте отказ обоих proxy и выбранное поведение `DIRECT`/без `DIRECT`.
10. Расширяйте GPO по OU небольшими группами.

Нельзя сначала включать SSL Bump, а затем распространять CA: это вызовет массовые
ошибки сертификатов.

## 9. Что пользователь может обойти

Mandatory GPO и machine certificate защищают настройки от стандартного пользователя,
но не от локального администратора. Кроме того, анализ могут обходить:

- portable-браузеры и неуправляемые приложения;
- VPN и сторонние proxy;
- приложения с собственным certificate store;
- certificate pinning и mTLS;
- прямой TCP/443 или QUIC/UDP 443;
- неуправляемые BYOD-устройства.

Чтобы гарантировать прохождение через Squid, нужны отсутствие локальных admin-прав,
контроль приложений и сетевой запрет прямого TCP/80, TCP/443 и UDP/443. Это уже режим
принудительного контроля: он может блокировать работу при отказе proxy и выходит за
рамки текущего режима «только анализ».

BYOD безопаснее выделить в отдельный сегмент без корпоративной TLS-инспекции.

## 10. Ротация CA

1. Распространите новый публичный CA через GPO.
2. Подтвердите получение CA клиентами.
3. Переключите Squid на новый inspection key/certificate.
4. Оставьте старый публичный CA на период перекрытия.
5. После подтверждения удалите старый CA отдельным изменением GPO.

Не удаляйте старый CA до переключения всех Squid-узлов.

## 11. Откат GPO

1. Измените PAC на `DIRECT` либо отключите proxy policy.
2. Обновите GPO и убедитесь, что клиенты больше не идут через TLS inspection.
3. Остановите SSL Bump/Squid только после переключения клиентов.
4. Удалите публичный inspection CA отдельной GPO после периода контроля.
5. Закройте доступ к ключу и сохраните аудит изменения.

Сначала отключается proxy, затем удаляется доверие CA — не наоборот.

## 12. Контрольный список приёмки

- [ ] CA есть в Local Machine Root на Windows.
- [ ] `chrome://policy`, `edge://policy`, `about:policies` показывают mandatory policy.
- [ ] Любой тестовый HTTPS-домен выдаёт сертификат inspection CA.
- [ ] Approved-домен отправляется в ICAP и получает категорию `approved`.
- [ ] Unapproved-кандидат создаёт `UNAPPROVED_AI_DOMAIN`.
- [ ] Неизвестный домен создаёт `UNCATALOGUED_DOMAIN`.
- [ ] Тело, prompt и синтетические TXT/CSV/JSON/PDF/DOCX появляются в JSONL.
- [ ] Если сохранение оригиналов выключено, файлы не создаются на диске.
- [ ] Если оно включено, проверены лимит, срок хранения, скачивание и права доступа.
- [ ] Web UI/API доступен только администраторам и не опубликован в Интернет.
- [ ] `action` всегда `LOG`.
- [ ] IP соответствует клиенту, а не балансировщику.
- [ ] Остановка ICAP не блокирует браузинг.
- [ ] Отказ одного Squid переключает на второй.
- [ ] Настроены срок хранения, доступ к журналам и оповещения.
- [ ] Пользователи уведомлены о TLS-инспекции и обработке содержимого.

## Официальные справочные материалы

- [Распространение сертификатов через Windows GPO](https://learn.microsoft.com/windows-server/identity/ad-cs/distribute-certificates-group-policy/)
- [Trusted Certificate profile в Microsoft Intune](https://learn.microsoft.com/en-us/intune/device-configuration/certificates/trusted-root-profiles)
- [Proxy support в Microsoft Edge](https://learn.microsoft.com/en-us/deployedge/configure-microsoft-edge-proxy-support)
- [Chrome Enterprise policies](https://chromeenterprise.google/intl/en_us/policies/)
- [Chrome policies на Linux](https://support.google.com/chrome/a/answer/9025927)
- [Firefox Proxy policy](https://mozilla.github.io/enterprise-admin-reference/reference/policies/proxy/)
- [Firefox policies.json](https://support.mozilla.org/en-US/kb/customizing-firefox-using-policiesjson)
- [Squid ICAP service](https://www.squid-cache.org/Doc/config/icap_service/)
- [Squid SSL Bump](https://www.squid-cache.org/Doc/config/ssl_bump/)
