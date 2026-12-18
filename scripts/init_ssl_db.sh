#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 /path/to/security_file_certgen /var/lib/squid/ssl_db" >&2
  exit 2
fi

helper="$1"
database="$2"
if [[ ! -x "$helper" ]]; then
  echo "Certificate helper is not executable: $helper" >&2
  exit 3
fi
if [[ -e "$database" ]]; then
  echo "Refusing to replace an existing SSL database: $database" >&2
  exit 4
fi
"$helper" -c -s "$database" -M 64MB
echo "Created SSL certificate database at $database"
