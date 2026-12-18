# Перенос AI Proxy в другую сеть и запуск через мобильную точку доступа

Эта инструкция относится к комплекту `ai-proxy-icap:1.5.9`: Squid работает на
Linux-сервере, Python-анализатор запускается в Docker на том же сервере, а клиенты
используют Squid как явный HTTP/HTTPS-прокси.

Используйте TLS-инспекцию только на устройствах и в сетях, администрирование которых
вам разрешено. Закрытый ключ лабораторного CA нельзя переносить на клиентские
компьютеры или публиковать в общей папке.

## 1. Что меняется при переходе в другую сеть

Нужно определить четыре значения:

| Параметр | Пример | Для чего нужен |
|---|---:|---|
| IP Squid-сервера | `192.168.10.20` | Этот адрес клиенты указывают как proxy |
| Клиентская подсеть | `192.168.10.0/24` | Squid разрешает подключения только из неё |
| IP администратора | `192.168.10.50/32` | Доступ к web-интерфейсу, если включён firewall |
| Порт Squid | `3128` | Порт явного proxy |

На Linux-сервере посмотрите текущие адреса и маршрут:

```bash
ip -4 address
ip route
```

На Windows-клиенте:

```powershell
ipconfig
```

Не копируйте примеры буквально. Если клиент получил `192.168.10.50` с маской
`255.255.255.0`, его сеть обычно будет `192.168.10.0/24`.

Для Squid-сервера предпочтительна DHCP reservation на роутере. Статический адрес
клиентскому компьютеру не требуется. Важно, чтобы адрес самого proxy не менялся или
чтобы у него было стабильное DNS-имя.

## 2. Рекомендуемая схема

```text
Windows/Linux клиент
        |
        | HTTP proxy, TCP/3128
        v
Linux: Squid + Docker ICAP
        |
        v
     Интернет
```

Squid и контейнер должны оставаться на одной Linux-машине. ICAP слушает только
`127.0.0.1:1344`; открывать порт `1344` в локальную сеть не нужно.

Если VPN запущен только на клиентском компьютере, запросы через proxy не будут
выходить через этот VPN: внешние соединения создаёт Squid-сервер. Для выхода через
VPN установите VPN на Squid-сервере или на его сетевом шлюзе.

## 3. Чистая установка в новой сети

### 3.1. Подготовка сети виртуальной машины

Выберите один вариант:

- **Bridged Adapter** — если физические клиенты должны обращаться к VM напрямую;
- **NAT Network** — если Squid и все клиенты являются виртуальными машинами;
- **NAT + Host-only** — если клиентом является только хост VirtualBox.

Обычный VirtualBox NAT не делает гостевую VM доступной другим физическим
компьютерам без port forwarding.

После запуска VM проверьте:

```bash
ip -4 address
ip route
ping -c 3 1.1.1.1
getent hosts example.com
```

### 3.2. Передача комплекта

На Linux-сервер должны быть переданы:

```text
ai-proxy-icap_1.5.9_linux-amd64.tar
ai-proxy-deploy_1.5.9.tar.gz
SHA256SUMS.txt
```

Проверка и распаковка:

```bash
cd /tmp
sha256sum -c SHA256SUMS.txt
sudo install -d -m 0755 /opt/ai-proxy-deploy
sudo tar -xzf ai-proxy-deploy_1.5.9.tar.gz -C /opt/ai-proxy-deploy
sudo cp ai-proxy-icap_1.5.9_linux-amd64.tar /opt/ai-proxy-deploy/
cd /opt/ai-proxy-deploy
```

### 3.3. Заполнение единого файла настроек

```bash
cp config.example.yaml config.install.yaml
nano config.install.yaml
```

Минимально проверьте следующие поля:

```yaml
sensor_id: squid-site-01

server:
  host: 127.0.0.1
  port: 1344

logging:
  path: /etc/AI_Proxy/logs/ai_traffic_events.jsonl
  health_path: /etc/AI_Proxy/logs/health.json

stored_files:
  enabled: true
  directory: /etc/AI_Proxy/files

web:
  enabled: true
  host: 0.0.0.0
  port: 8080
  username: admin
  password: ЗАМЕНИТЕ_НА_ДЛИННЫЙ_УНИКАЛЬНЫЙ_ПАРОЛЬ
  tls:
    enabled: false
    cert_file: null
    key_file: null

deployment:
  image_archive: ./ai-proxy-icap_1.5.9_linux-amd64.tar
  install_dir: /opt/ai-proxy-deploy
  lan_cidr: 192.168.10.0/24
  proxy_port: 3128
  squid_user: proxy
  certgen: /usr/lib/squid/security_file_certgen
  ssl_db: /var/lib/squid/ssl_db
  ca_dir: /etc/squid/ai-traffic-control/ca
  bypass_domains_file: /etc/AI_Proxy/bypass_domains.txt
  bypass_acl_file: /etc/AI_Proxy/acl/bypass_domain_regex.txt
  configure_firewall: false
  admin_cidr: 192.168.10.50/32
  web_dns_name: proxy.lab.local
  web_ip: 192.168.10.20
```

Назначение сетевых полей:

- `lan_cidr` — подсеть клиентских устройств, а не Docker-подсеть и не внешний IP;
- `admin_cidr` — один адрес `/32` или подсеть, которой разрешён web-интерфейс;
- `web_ip` — адрес Linux-сервера; он особенно важен при включённом `web.tls`;
- `server.host` оставьте `127.0.0.1`;
- `web.host` задайте `0.0.0.0`, только если UI должен открываться из LAN;
- `configure_firewall: true` используйте только после проверки правильности CIDR.

Если клиентов несколько подсетей, установщик принимает один `lan_cidr`. После
установки добавьте дополнительные сети в `/etc/squid/squid.conf`, например:

```squidconf
acl localnet src 192.168.10.0/24
acl localnet src 192.168.20.0/24
```

### 3.4. Установка и запуск

```bash
cd /opt/ai-proxy-deploy
sudo bash ./install_server.sh ./config.install.yaml
```

Установщик:

- установит Squid, Docker и зависимости на Ubuntu/Debian;
- загрузит готовый Docker image;
- создаст лабораторный CA и `ssl_db`, если их ещё нет;
- создаст `/etc/squid/squid.conf`;
- запустит контейнер и Squid.

После завершения проверьте:

```bash
sudo squid -k parse
sudo systemctl status squid --no-pager
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml ps
sudo ss -lntp | grep -E ':(3128|1344|8080)'
```

Ожидается:

- Squid слушает `*:3128`;
- ICAP слушает только `127.0.0.1:1344`;
- контейнер `ai-proxy-icap` имеет состояние `healthy`;
- web-порт слушает адрес из `web.host`, если UI включён.

## 4. Перенос уже установленного сервера в другую сеть

Не запускайте установщик повторно без резервной копии: он генерирует новый
`/etc/squid/squid.conf` из шаблона и тем самым может убрать добавленные вручную ACL,
VPN-исключения и нестандартные порты.

### 4.1. Сделайте резервные копии

```bash
sudo cp -a /etc/squid/squid.conf /etc/squid/squid.conf.before-network-change
sudo cp -a /etc/AI_Proxy/config.yaml /etc/AI_Proxy/config.yaml.before-network-change
sudo ufw status numbered
```

### 4.2. Измените разрешённую клиентскую сеть

Откройте:

```bash
sudoedit /etc/squid/squid.conf
```

Найдите `acl localnet src` и замените старую сеть:

```squidconf
acl localnet src 192.168.10.0/24
```

Сохраните вручную добавленные строки `bypass_tls`, `bypass_http`, VPN ACL и
`adaptation_access`.

Если адрес сервера изменился, строку вида `http_port 3128 ...` менять не требуется:
порт без IP слушает все назначенные серверу интерфейсы. Клиентам потребуется новый
IP или обновлённая DNS-запись.

### 4.3. Обновите firewall

Если UFW активен:

```bash
sudo ufw allow from 192.168.10.0/24 to any port 3128 proto tcp
sudo ufw allow from 192.168.10.50/32 to any port 8080 proto tcp
sudo ufw status numbered
```

После проверки удалите старые правила по их номерам командой
`sudo ufw delete НОМЕР`. Не открывайте `3128`, `8080` или `1344` для всего Интернета.

### 4.4. Web-интерфейс

При обычном HTTP и `web.host: 0.0.0.0` новый IP в конфигурации приложения указывать
не нужно. UI будет доступен по новому адресу сервера:

```text
http://НОВЫЙ_IP:8080/
```

Если включён `web.tls` и сертификат UI выпущен только на старый IP, выпустите новый
сертификат с новым IP или используйте стабильное DNS-имя. Лабораторный CA при этом
можно сохранить.

### 4.5. Примените изменения

```bash
sudo squid -k parse
sudo squid -k reconfigure
sudo systemctl status squid --no-pager
```

Контейнер перезапускать не требуется, если менялся только `acl localnet`. Если вы
меняли `/etc/AI_Proxy/config.yaml`, выполните:

```bash
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml \
  up -d --force-recreate
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml ps
```

## 5. Настройка нового Windows-клиента

### 5.1. Проверьте доступность сервера

```powershell
Test-NetConnection IP_SQUID -Port 3128
```

Продолжайте только при `TcpTestSucceeded : True`.

### 5.2. Установите только публичный CA

С сервера копируется файл:

```text
/etc/squid/ai-traffic-control/ca/ai-lab-ca.crt
```

Закрытый файл `ai-lab-ca.key` остаётся исключительно на Squid-сервере.

В PowerShell от имени администратора:

```powershell
certutil -addstore -f Root C:\Temp\ai-lab-ca.crt
```

Chrome и Edge используют системное хранилище Windows. Firefox в зависимости от
политики и версии может потребовать отдельного импорта CA в Authorities.

### 5.3. Укажите proxy Windows

```text
Параметры → Сеть и Интернет → Прокси → Использовать прокси-сервер
Адрес: IP_SQUID
Порт: 3128
```

В исключениях оставьте как минимум:

```text
127.0.0.1;localhost
```

Полностью перезапустите браузер после изменения proxy.

### 5.4. Контрольная проверка

```powershell
curl.exe -x http://IP_SQUID:3128 -I https://example.com
```

На сервере одновременно откройте журналы:

```bash
sudo tail -f /var/log/squid/ai_access.log
sudo tail -f /etc/AI_Proxy/logs/ai_traffic_events.jsonl
```

Затем отправьте тестовый текстовый запрос в разрешённом для проверки ИИ-сервисе.

## 6. Запуск после перезагрузки

Службы уже должны запускаться автоматически:

```bash
sudo systemctl enable squid docker
```

Ручной запуск и проверка:

```bash
sudo systemctl start docker
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml up -d
sudo systemctl start squid

sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml ps
sudo systemctl status squid --no-pager
```

Остановка:

```bash
sudo systemctl stop squid
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml down
```

Сначала удалите proxy из настроек клиентов и только потом останавливайте Squid.

## 7. Домены без расшифровки и анализа

Редактируйте:

```text
/etc/AI_Proxy/bypass_domains.txt
```

Формат:

```text
updates.example.org
*.trusted.example.org
re:^(?:api|cdn)\.example\.net$
```

Применение:

```bash
sudo bash /opt/ai-proxy-deploy/update_bypass_domains.sh \
  /etc/AI_Proxy/config.yaml
```

Скрипт компилирует ACL, проверяет конфигурацию Squid и выполняет reconfigure.

## 8. Журналы и файлы

```text
/etc/AI_Proxy/logs/ai_traffic_events.jsonl  — события анализатора
/etc/AI_Proxy/logs/health.json              — состояние анализатора
/etc/AI_Proxy/files/                        — сохранённые оригиналы файлов
/var/log/squid/ai_access.log                — запросы Squid и корреляция ICAP
/var/log/squid/cache.log                    — ошибки Squid
```

Оригиналы файлов сохраняются только при `stored_files.enabled: true` и в пределах
заданных ограничений размера/срока хранения.

## 9. Работа через точку доступа телефона

Да, это может работать, если Squid-сервер и клиент видят друг друга внутри сети
телефонной точки доступа.

### Вариант A: физический Linux-сервер и клиент подключены к телефону

1. Подключите оба компьютера к одной точке доступа.
2. На Linux определите IP и подсеть командой `ip -4 address`.
3. Укажите эту подсеть в `acl localnet src` или `deployment.lan_cidr`.
4. На клиенте выполните `Test-NetConnection IP_SQUID -Port 3128`.
5. Установите CA и укажите `IP_SQUID:3128` как proxy.

CGNAT мобильного оператора не мешает: клиент обращается к proxy локально, а наружу
выходит сам Squid-сервер.

### Вариант B: Squid находится в VirtualBox на одном ноутбуке, клиент — другой ПК

Самый простой вариант — **Bridged Adapter** к Wi-Fi-интерфейсу ноутбука. VM должна
получить отдельный адрес от телефона, после чего второй компьютер использует этот
адрес как proxy.

Однако Wi-Fi bridging в VirtualBox и некоторые драйверы работают нестабильно. Если
VM не получает адрес или недоступна со второго компьютера, используйте:

- Linux-сервер без VM;
- обычный роутер вместо телефона;
- NAT с явно настроенным port forwarding через хост и отдельным firewall-правилом.

В режиме обычного VirtualBox NAT адрес гостя `10.0.2.x` напрямую со второго
компьютера недоступен.

### Ограничение: изоляция клиентов hotspot

Некоторые телефоны запрещают подключённым Wi-Fi-клиентам обращаться друг к другу
(AP/client isolation). Проверяется с клиентского Windows-компьютера:

```powershell
Test-NetConnection IP_SQUID -Port 3128
```

Если TCP-проверка не проходит при работающем Squid и разрешающем firewall, а оба
устройства подключены к одному телефону, вероятнее всего включена изоляция клиентов.
Исправить её настройками Squid нельзя; используйте другой hotspot/роутер либо
разместите proxy на устройстве, доступном клиенту.

### DHCP и смена адресов

Телефон обычно не умеет DHCP reservation, поэтому после переподключения IP
Squid-сервера может измениться. Перед тестом снова выполните `ip -4 address` и
обновите адрес proxy на клиенте. Не задавайте случайный статический IP без проверки
подсети, шлюза и диапазона DHCP телефона.

### VPN на клиенте

При включённом явном proxy браузер передаёт запрос Squid-серверу, и уже сервер
создаёт внешнее соединение. Поэтому такой трафик не проходит через VPN, запущенный
только на клиенте. Если требуется VPN-выход, подключите VPN на Squid-сервере и
разрешите VPN-клиенту доступ к локальной подсети hotspot.

## 10. Быстрая диагностика

На сервере:

```bash
sudo squid -k parse
sudo systemctl status squid --no-pager
sudo ss -lntp | grep -E ':(3128|1344|8080)'
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml ps
sudo docker compose -f /opt/ai-proxy-deploy/compose.prebuilt.yaml logs --tail=100
sudo tail -n 100 /var/log/squid/cache.log
```

На Windows:

```powershell
ipconfig
Test-NetConnection IP_SQUID -Port 3128
curl.exe -x http://IP_SQUID:3128 -I https://example.com
```

Интерпретация:

- порт `3128` недоступен — проблема сети VM, hotspot, firewall или `http_port`;
- Squid возвращает `Access Denied` — клиентская сеть отсутствует в `localnet`;
- ошибка сертификата — CA не установлен в нужное хранилище;
- сайты открываются, но событий нет — проверьте контейнер, ICAP и bypass-список;
- UI недоступен — проверьте `web.enabled`, `web.host`, web-порт и firewall;
- VPN клиента не меняет внешний IP браузера — это ожидаемо для удалённого proxy.

## 11. Контрольный список

- [ ] Squid-сервер имеет известный LAN IP.
- [ ] В `acl localnet src` указана фактическая клиентская подсеть.
- [ ] TCP/3128 разрешён только нужной подсети.
- [ ] TCP/1344 не опубликован в LAN.
- [ ] UI разрешён только администраторам.
- [ ] На клиентах установлен только публичный CA `.crt`.
- [ ] Закрытый ключ CA `.key` остаётся на сервере.
- [ ] `Test-NetConnection IP_SQUID -Port 3128` успешен.
- [ ] `squid -k parse` завершается без `FATAL`.
- [ ] Контейнер имеет состояние `healthy`.
- [ ] Тестовый запрос появляется в JSONL и web-интерфейсе.

