# Перенос готового контейнера в VirtualBox

Поставка состоит из двух файлов:

- `ai-proxy-icap_1.5.9_linux-amd64.tar` — готовый Docker image;
- `ai-proxy-deploy_1.5.9.tar.gz` — Compose, конфигурация, Squid-шаблон и установщик.

Сверьте SHA-256 по приложенному `SHA256SUMS.txt` до загрузки образа.

## 1. Параметры виртуальной машины

Для лаборатории достаточно:

- Ubuntu Server 24.04 LTS, архитектура x86_64/amd64;
- 2 vCPU;
- 4 ГБ RAM;
- 30 ГБ динамического диска;
- включённые VT-x/AMD-V и Nested Paging;
- системное время и NTP включены.

### Рекомендуемая сеть VirtualBox

Выберите схему по расположению клиентов:

- все три компьютера являются VM — одна NAT Network `ai-lab` с DHCP;
- Windows/Linux-клиенты физические и находятся в вашей LAN — у Squid-VM используйте
  Bridged Adapter, выбрав реальную Ethernet/Wi-Fi карту хоста;
- клиентом является только компьютер-хост VirtualBox — адаптер №1 NAT для Интернета,
  адаптер №2 Host-only для связи хост ↔ Squid-VM.

Bridged Adapter делает TCP/3128 видимым в физической LAN, поэтому разрешайте его
firewall только из вашей клиентской подсети. NAT Network по умолчанию удобнее и
безопаснее для полностью виртуального стенда.

Создайте NAT Network с DHCP, например `ai-lab`, сеть `192.168.50.0/24`. В GUI:

```text
Tools → Network → NAT Networks → Create
Network CIDR: 192.168.50.0/24
DHCP: Enabled
```

Или на хосте:

```bash
VBoxManage natnetwork add \
  --netname ai-lab \
  --network "192.168.50.0/24" \
  --enable \
  --dhcp on
VBoxManage natnetwork start --netname ai-lab
```

Подключите Squid-ВМ и тестовые клиентские ВМ к одной NAT Network `ai-lab`. В отличие
от обычного режима NAT, NAT Network позволяет ВМ общаться друг с другом и выходить
в Интернет.

Для Squid-сервера задайте DHCP reservation, если VirtualBox/ваш DHCP это позволяет,
и создайте DNS-имя `proxy.lab.local`. Squid не привязан к конкретному IP (`http_port
3128`), но клиенты должны находить сервер по стабильному имени. Если локального DNS
нет, для первого теста используйте выданный DHCP-адрес и затем настройте reservation.

Bridged Adapter используйте только если VM должна обслуживать физическую LAN. Тогда
обязательно ограничьте TCP/3128 firewall-правилом; ICAP 1344 наружу не открывайте.

## 2. Установка базовых компонентов

Этот раздел нужен для ручного развёртывания. Если будете использовать
`install_server.sh` из следующего раздела, он установит Squid, Docker и зависимости
самостоятельно.

На VM:

```bash
sudo apt update
sudo apt install -y squid-openssl ca-certificates curl openssl jq
```

Установите Docker Engine и Compose plugin из официального Docker apt-репозитория:
[Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/). После
установки проверьте:

```bash
sudo systemctl enable --now docker
sudo docker version
sudo docker compose version
```

## 3. Передача файлов на VM

Например, с Windows-хоста:

```powershell
scp ai-proxy-icap_1.5.9_linux-amd64.tar `
  ai-proxy-deploy_1.5.9.tar.gz `
  SHA256SUMS.txt `
  admin@proxy.lab.local:/tmp/
```

На VM:

```bash
cd /tmp
sha256sum -c SHA256SUMS.txt
sudo docker load -i ai-proxy-icap_1.5.9_linux-amd64.tar
sudo docker image inspect ai-proxy-icap:1.5.9 \
  --format '{{.Os}}/{{.Architecture}} {{index .RepoTags 0}}'
```

Ожидается `linux/amd64 ai-proxy-icap:1.5.9`.

### Быстрая установка из одного файла настроек

Вместо ручных разделов 4–6 можно передать установщику заполненную копию шаблона:

```bash
sudo install -d -m 0755 /opt/ai-proxy-deploy
sudo tar -xzf /tmp/ai-proxy-deploy_1.5.9.tar.gz -C /opt/ai-proxy-deploy
sudo cp /tmp/ai-proxy-icap_1.5.9_linux-amd64.tar /opt/ai-proxy-deploy/
cd /opt/ai-proxy-deploy
cp config.example.yaml config.install.yaml
nano config.install.yaml
sudo bash ./install_server.sh ./config.install.yaml
```

Проверьте всю секцию `deployment`, задайте свою клиентскую сеть в `lan_cidr`, IP
сервера в `web_ip`, сеть администратора в `admin_cidr`, а также параметры `web` и
сильный пароль. Сценарий не меняет режим сетевого адаптера VirtualBox и не ставит
CA/proxy на клиенты. Ручные разделы ниже сохранены для диагностики и выборочного
развёртывания.

## 4. Распаковка deployment-архива

```bash
sudo install -d -m 0755 /opt/ai-proxy-deploy
sudo tar -xzf /tmp/ai-proxy-deploy_1.5.9.tar.gz -C /opt/ai-proxy-deploy
cd /opt/ai-proxy-deploy

sudo install -d -o 10001 -g 10001 -m 0750 /etc/AI_Proxy/logs
sudo install -d -o 10001 -g proxy -m 2750 /etc/AI_Proxy/acl
sudo install -d -o 10001 -g 10001 -m 0700 /etc/AI_Proxy/files
sudo install -d -o root -g 10001 -m 0750 /etc/AI_Proxy/web-tls
sudo install -o root -g 10001 -m 0640 \
  config.example.yaml /etc/AI_Proxy/config.yaml
sudoedit /etc/AI_Proxy/config.yaml
```

Проверьте `sensor_id`, регулярки доменов и пути:

```yaml
logging:
  path: /etc/AI_Proxy/logs/ai_traffic_events.jsonl
  health_path: /etc/AI_Proxy/logs/health.json
request_body:
  enabled: true
  max_characters: 200000
stored_files:
  enabled: true
  directory: /etc/AI_Proxy/files
  max_file_bytes: 104857600
  max_total_bytes: 536870912
  retention_days: 7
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

Защитите конфигурацию: `sudo chown root:10001 /etc/AI_Proxy/config.yaml` и
`sudo chmod 0640 /etc/AI_Proxy/config.yaml`. В Host-only лаборатории откройте
`http://192.168.56.10:8080/` и разрешите порт firewall только с IP администратора.
Для рабочей сети включите `web.tls` либо поставьте UI за HTTPS reverse proxy.

В полном режиме Squid передаёт в ICAP запросы ко всем доменам, кроме явно внесённых
в `bypass_domains.txt`. Каталог регулярных выражений используется для классификации
ИИ-сервисов, а не для отбора трафика.

## 5. Запуск готового образа

```bash
cd /opt/ai-proxy-deploy
sudo docker compose -f compose.prebuilt.yaml up -d
sudo docker compose -f compose.prebuilt.yaml ps
sudo docker compose -f compose.prebuilt.yaml logs --tail=100 ai-proxy
sudo docker compose -f compose.prebuilt.yaml exec ai-proxy \
  python /app/scripts/icap_smoke_test.py
```

Ожидаются `healthy` и `ICAP/1.0 204 No Content`.

При необходимости экспортируйте каталог в ACL-файлы для ручного аудита. В полном
режиме они не ограничивают отправку запросов в ICAP:

```bash
sudo docker compose -f compose.prebuilt.yaml exec ai-proxy \
  python /app/scripts/export_domain_regex.py \
  --config /etc/AI_Proxy/config.yaml \
  --output /etc/AI_Proxy/acl
```

## 6. Настройка Squid

Создайте лабораторный CA:

```bash
sudo bash ./create_lab_ca.sh --confirm-lab-ca /etc/squid/ai-traffic-control/ca
sudo chown -R root:proxy /etc/squid/ai-traffic-control
sudo chmod 0750 /etc/squid/ai-traffic-control/ca
sudo chmod 0640 /etc/squid/ai-traffic-control/ca/ai-lab-ca.key
sudo chmod 0644 /etc/squid/ai-traffic-control/ca/ai-lab-ca.crt
```

Создайте ssl_db:

```bash
sudo bash ./init_ssl_db.sh /usr/lib/squid/security_file_certgen /var/lib/squid/ssl_db
sudo chown -R proxy:proxy /var/lib/squid/ssl_db
```

Скопируйте и отредактируйте шаблон:

```bash
sudo cp /etc/squid/squid.conf /etc/squid/squid.conf.original
sudo cp squid.conf.example /etc/squid/squid.conf
sudoedit /etc/squid/squid.conf
```

Замените:

- `__LAN_CIDR__` → сеть NAT Network, например `192.168.50.0/24`;
- `__PROXY_PORT__` → `3128`;
- `__CA_CERT__` → `/etc/squid/ai-traffic-control/ca/ai-lab-ca.crt`;
- `__CA_KEY__` → `/etc/squid/ai-traffic-control/ca/ai-lab-ca.key`;
- `__CERTGEN__` → `/usr/lib/squid/security_file_certgen`;
- `__SSL_DB__` → `/var/lib/squid/ssl_db`;
- `__BYPASS_ACL__` → `/etc/AI_Proxy/acl/bypass_domain_regex.txt`.

Перед проверкой Squid создайте список доменов без анализа и скомпилируйте его:

```bash
sudo install -o root -g proxy -m 0640 bypass_domains.txt /etc/AI_Proxy/bypass_domains.txt
sudo python3 ./compile_bypass_domains.py \
  /etc/AI_Proxy/bypass_domains.txt \
  /etc/AI_Proxy/acl/bypass_domain_regex.txt
sudo chown root:proxy /etc/AI_Proxy/acl/bypass_domain_regex.txt
```

Проверка и запуск:

```bash
sudo squid -k parse
sudo systemctl enable --now squid
sudo ss -lntp | grep -E ':(3128|1344)'
```

Ожидается `*:3128` для Squid и `127.0.0.1:1344` для ICAP.

## 7. Клиенты

В браузерах укажите proxy `proxy.lab.local:3128` либо временно текущий DHCP-адрес
VM. Перенесите на клиенты только публичный файл
`/etc/squid/ai-traffic-control/ca/ai-lab-ca.crt`; закрытый `.key` остаётся на VM.

Проверяйте события:

```bash
sudo tail -f /etc/AI_Proxy/logs/ai_traffic_events.jsonl
sudo cat /etc/AI_Proxy/logs/health.json | jq
sudo tail -f /var/log/squid/ai_access.log
```

## 8. Обновление и откат

Загрузка новой версии:

```bash
sudo docker load -i ai-proxy-icap_NEW_linux-amd64.tar
sudo docker compose -f compose.prebuilt.yaml up -d
```

Остановка контейнера:

```bash
sudo docker compose -f compose.prebuilt.yaml down
```

Благодаря `bypass=1` остановка ICAP не должна намеренно блокировать запросы, однако
этот отказ обязательно проверьте на стенде. Для полного отката сначала удалите proxy
из настроек клиентов, затем остановите Squid и только после этого удаляйте доверие CA.
