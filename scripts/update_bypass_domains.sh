#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 || $# -ne 1 ]]; then
  echo "Usage: sudo bash $0 /etc/AI_Proxy/config.yaml" >&2
  exit 2
fi
settings="$(readlink -f -- "$1")"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
mapfile -t values < <(python3 - "$settings" <<'PY'
from pathlib import Path
import sys
import yaml
data = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
deployment = data.get("deployment") or {}
for key in ("bypass_domains_file", "bypass_acl_file", "squid_user"):
    value = deployment.get(key)
    if not value:
        raise SystemExit(f"deployment.{key} is required")
    print(value)
PY
)
[[ ${#values[@]} -eq 3 ]] || { echo "Invalid deployment settings" >&2; exit 3; }
python3 "$script_dir/compile_bypass_domains.py" "${values[0]}" "${values[1]}"
chown root:"${values[2]}" "${values[1]}"
chmod 0640 "${values[1]}"
squid -k parse
squid -k reconfigure
echo "Bypass domains applied without restarting Squid"
