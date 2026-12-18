#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 || $# -ne 1 ]]; then
  echo "Usage: sudo bash $0 /path/to/config.install.yaml" >&2
  exit 2
fi

settings="$(readlink -f -- "$1")"
[[ -f "$settings" ]] || { echo "Settings file not found: $settings" >&2; exit 3; }
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

asset() {
  local name="$1" candidate
  for candidate in "$script_dir/$name" "$script_dir/../$name" \
                   "$script_dir/../deployment/$name" "$script_dir/../scripts/$name"; do
    if [[ -f "$candidate" ]]; then
      readlink -f -- "$candidate"
      return 0
    fi
  done
  echo "Required deployment asset not found: $name" >&2
  return 1
}

if [[ ! -f /etc/os-release ]]; then
  echo "Unsupported operating system" >&2
  exit 4
fi
# shellcheck disable=SC1091
source /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) echo "This installer currently supports Ubuntu and Debian only" >&2; exit 4 ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y squid-openssl ca-certificates curl openssl jq python3 python3-yaml
if ! command -v docker >/dev/null; then
  apt-get install -y docker.io
fi
systemctl enable --now docker
if ! docker compose version >/dev/null 2>&1; then
  apt-get install -y docker-compose-v2 || apt-get install -y docker-compose-plugin
fi

mapfile -t values < <(python3 - "$settings" <<'PY'
import ipaddress
from pathlib import Path
import sys
import yaml

path = Path(sys.argv[1])
data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
deployment = data.get("deployment") or {}
web = data.get("web") or {}
tls = web.get("tls") or {}

def required(name):
    value = deployment.get(name)
    if value is None or value == "":
        raise SystemExit(f"deployment.{name} is required")
    return value

items = [
    required("image_archive"), required("install_dir"), required("lan_cidr"),
    required("proxy_port"), required("squid_user"), required("certgen"),
    required("ssl_db"), required("ca_dir"), required("bypass_domains_file"),
    required("bypass_acl_file"), deployment.get("configure_firewall", False),
    required("admin_cidr"), required("web_dns_name"), required("web_ip"),
    web.get("enabled", False), web.get("port", 8080), tls.get("enabled", False),
]
ipaddress.ip_network(str(items[2]), strict=False)
ipaddress.ip_network(str(items[11]), strict=False)
ipaddress.ip_address(str(items[13]))
if not 1 <= int(items[3]) <= 65535 or not 1 <= int(items[15]) <= 65535:
    raise SystemExit("proxy_port and web.port must be between 1 and 65535")
for index in (1, 5, 6, 7, 8, 9):
    if not Path(str(items[index])).is_absolute():
        raise SystemExit("deployment paths except image_archive must be absolute")
for item in items:
    value = str(item).lower() if isinstance(item, bool) else str(item)
    if "\n" in value or "\r" in value:
        raise SystemExit("deployment values must be single-line")
    print(value)
PY
)

if [[ ${#values[@]} -ne 17 ]]; then
  echo "Could not read all deployment settings" >&2
  exit 5
fi
image_archive="${values[0]}"
install_dir="${values[1]}"
lan_cidr="${values[2]}"
proxy_port="${values[3]}"
squid_user="${values[4]}"
certgen="${values[5]}"
ssl_db="${values[6]}"
ca_dir="${values[7]}"
bypass_domains="${values[8]}"
bypass_acl="${values[9]}"
configure_firewall="${values[10]}"
admin_cidr="${values[11]}"
web_dns="${values[12]}"
web_ip="${values[13]}"
web_enabled="${values[14]}"
web_port="${values[15]}"
web_tls="${values[16]}"

if [[ "$image_archive" != /* ]]; then
  image_archive="$(dirname -- "$settings")/${image_archive#./}"
fi
image_archive="$(readlink -f -- "$image_archive")"
[[ -f "$image_archive" ]] || { echo "Docker image archive not found: $image_archive" >&2; exit 6; }
[[ "$install_dir" != "/" ]] || { echo "Refusing to use / as install_dir" >&2; exit 6; }
getent passwd "$squid_user" >/dev/null || { echo "Squid user does not exist: $squid_user" >&2; exit 6; }

compose_source="$(asset compose.prebuilt.yaml)"
config_source="$settings"
squid_template="$(asset squid.conf.example)"
ca_script="$(asset create_lab_ca.sh)"
ssl_db_script="$(asset init_ssl_db.sh)"
web_tls_script="$(asset create_web_tls_cert.sh)"
compiler="$(asset compile_bypass_domains.py)"
update_bypass_script="$(asset update_bypass_domains.sh)"
bypass_template="$(asset bypass_domains.txt)"
dashboard_hidden_template="$(asset dashboard_hidden_domains.txt)"

systemctl stop squid 2>/dev/null || true
install -d -m 0755 "$install_dir"
install -o root -g root -m 0644 "$compose_source" "$install_dir/compose.prebuilt.yaml"
install -o root -g root -m 0755 "$ca_script" "$install_dir/create_lab_ca.sh"
install -o root -g root -m 0755 "$ssl_db_script" "$install_dir/init_ssl_db.sh"
install -o root -g root -m 0755 "$web_tls_script" "$install_dir/create_web_tls_cert.sh"
install -o root -g root -m 0755 "$compiler" "$install_dir/compile_bypass_domains.py"
install -o root -g root -m 0755 "$update_bypass_script" "$install_dir/update_bypass_domains.sh"
install -o root -g root -m 0644 "$squid_template" "$install_dir/squid.conf.example"
install -o root -g root -m 0644 "$dashboard_hidden_template" "$install_dir/dashboard_hidden_domains.txt"

install -d -o 10001 -g 10001 -m 0750 /etc/AI_Proxy/logs
install -d -o 10001 -g "$squid_user" -m 2750 /etc/AI_Proxy/acl
install -d -o 10001 -g 10001 -m 0700 /etc/AI_Proxy/files
install -d -o root -g 10001 -m 0750 /etc/AI_Proxy/web-tls
install -o root -g 10001 -m 0640 "$config_source" /etc/AI_Proxy/config.yaml
if [[ ! -e /etc/AI_Proxy/acl/dashboard_hidden_domains.txt ]]; then
  install -o 10001 -g 10001 -m 0640 "$dashboard_hidden_template" \
    /etc/AI_Proxy/acl/dashboard_hidden_domains.txt
fi

if [[ ! -e "$bypass_domains" ]]; then
  install -d -o root -g root -m 0755 "$(dirname -- "$bypass_domains")"
  install -o root -g "$squid_user" -m 0640 "$bypass_template" "$bypass_domains"
fi
python3 "$compiler" "$bypass_domains" "$bypass_acl"
chown root:"$squid_user" "$bypass_acl"
chmod 0640 "$bypass_acl"

if [[ ! -e "$ca_dir/ai-lab-ca.crt" && ! -e "$ca_dir/ai-lab-ca.key" ]]; then
  bash "$ca_script" --confirm-lab-ca "$ca_dir"
elif [[ ! -e "$ca_dir/ai-lab-ca.crt" || ! -e "$ca_dir/ai-lab-ca.key" ]]; then
  echo "Incomplete CA state in $ca_dir; refusing to overwrite it" >&2
  exit 7
fi
chown -R root:"$squid_user" "$(dirname -- "$ca_dir")"
chmod 0750 "$ca_dir"
chmod 0640 "$ca_dir/ai-lab-ca.key"
chmod 0644 "$ca_dir/ai-lab-ca.crt"

if [[ ! -d "$ssl_db" ]]; then
  bash "$ssl_db_script" "$certgen" "$ssl_db"
fi
chown -R "$squid_user":"$squid_user" "$ssl_db"

if [[ "$web_enabled" == "true" && "$web_tls" == "true" && ! -e /etc/AI_Proxy/web-tls/web.crt ]]; then
  bash "$web_tls_script" "$ca_dir" /etc/AI_Proxy/web-tls "$web_dns" "$web_ip"
fi

temporary="$(mktemp)"
trap 'rm -f -- "$temporary"' EXIT
python3 - "$squid_template" "$temporary" "$lan_cidr" "$proxy_port" \
  "$ca_dir/ai-lab-ca.crt" "$ca_dir/ai-lab-ca.key" "$certgen" "$ssl_db" "$bypass_acl" <<'PY'
from pathlib import Path
import re
import sys

source, output, lan, port, cert, key, certgen, database, bypass = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
values = {
    "__LAN_CIDR__": lan, "__PROXY_PORT__": port, "__CA_CERT__": cert,
    "__CA_KEY__": key, "__CERTGEN__": certgen, "__SSL_DB__": database,
    "__BYPASS_ACL__": bypass,
}
for marker, value in values.items():
    text = text.replace(marker, value)
left = re.findall(r"__[A-Z_]+__", text)
if left:
    raise SystemExit(f"unresolved squid placeholders: {sorted(set(left))}")
Path(output).write_text(text, encoding="utf-8")
PY
if [[ -f /etc/squid/squid.conf ]] && ! cmp -s "$temporary" /etc/squid/squid.conf; then
  cp -a /etc/squid/squid.conf "/etc/squid/squid.conf.before-ai-proxy.$(date +%Y%m%d%H%M%S)"
fi
install -o root -g root -m 0644 "$temporary" /etc/squid/squid.conf

docker load -i "$image_archive"
image_name="$(awk '$1 == "image:" {print $2; exit}' "$install_dir/compose.prebuilt.yaml")"
docker run --rm -v /etc/AI_Proxy/config.yaml:/etc/AI_Proxy/config.yaml:ro \
  --entrypoint python "$image_name" /app/src/main.py \
  --config /etc/AI_Proxy/config.yaml --check-config

docker compose -f "$install_dir/compose.prebuilt.yaml" up -d --force-recreate
squid -k parse
systemctl enable --now squid

if [[ "$configure_firewall" == "true" ]]; then
  if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
    ufw allow from "$lan_cidr" to any port "$proxy_port" proto tcp
    if [[ "$web_enabled" == "true" ]]; then
      ufw allow from "$admin_cidr" to any port "$web_port" proto tcp
    fi
  else
    echo "UFW is not active; no firewall rules were changed"
  fi
fi

docker compose -f "$install_dir/compose.prebuilt.yaml" ps
systemctl --no-pager --full status squid | sed -n '1,12p'
echo "Installation complete. Proxy port: $proxy_port; LAN: $lan_cidr"
echo "Edit trusted bypass domains in: $bypass_domains"
echo "Apply bypass changes with: sudo bash $install_dir/update_bypass_domains.sh /etc/AI_Proxy/config.yaml"
echo "Edit dashboard-only exclusions in: /etc/AI_Proxy/acl/dashboard_hidden_domains.txt"
echo "VirtualBox networking and client CA/proxy policies are configured separately."
