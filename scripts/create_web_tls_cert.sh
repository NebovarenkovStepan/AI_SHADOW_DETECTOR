#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 /path/to/ca /path/to/web-tls proxy.lab.local 192.168.56.10" >&2
  exit 2
fi

ca_dir="$1"
output_dir="$2"
dns_name="$3"
ip_address="$4"

ca_cert="$ca_dir/ai-lab-ca.crt"
ca_key="$ca_dir/ai-lab-ca.key"
if [[ ! -r "$ca_cert" || ! -r "$ca_key" ]]; then
  echo "Laboratory CA certificate or key is not readable in $ca_dir" >&2
  exit 3
fi
if [[ -e "$output_dir/web.crt" || -e "$output_dir/web.key" ]]; then
  echo "Refusing to replace an existing web certificate in $output_dir" >&2
  exit 4
fi

install -d -m 0750 "$output_dir"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$temporary/web.key" -out "$temporary/web.csr" \
  -subj "/CN=$dns_name" \
  -addext "subjectAltName=DNS:$dns_name,IP:$ip_address" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"

openssl x509 -req -in "$temporary/web.csr" \
  -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
  -out "$temporary/web.crt" -days 397 -sha256 -copy_extensions copy

install -o root -g 10001 -m 0640 "$temporary/web.key" "$output_dir/web.key"
install -o root -g 10001 -m 0644 "$temporary/web.crt" "$output_dir/web.crt"
echo "Created web TLS certificate for $dns_name / $ip_address in $output_dir"
