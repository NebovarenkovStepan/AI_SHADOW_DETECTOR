#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" != "--confirm-lab-ca" || -z "${2:-}" ]]; then
  echo "Usage: $0 --confirm-lab-ca OUTPUT_DIRECTORY" >&2
  exit 2
fi

output="$2"
mkdir -p "$output"
if [[ -e "$output/ai-lab-ca.key" || -e "$output/ai-lab-ca.crt" ]]; then
  echo "Refusing to overwrite an existing CA" >&2
  exit 3
fi

umask 077
openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 365 \
  -keyout "$output/ai-lab-ca.key" -out "$output/ai-lab-ca.crt" \
  -subj "/CN=AI Traffic Control LAB CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
chmod 600 "$output/ai-lab-ca.key"
chmod 644 "$output/ai-lab-ca.crt"
echo "Created LAB CA. Protect the key; distribute only ai-lab-ca.crt."
