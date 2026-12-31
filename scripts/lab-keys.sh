#!/bin/sh
# One-shot lab PKI. Keep the CA, server and agent directories separate.
set -eu
umask 077
root=${1:-.local/pki}
mkdir -p "$(dirname "$root")"
mkdir -m 700 "$root" || { echo "Refusing to overwrite an existing PKI" >&2; exit 1; }
cd "$root"
mkdir server agent
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ca.key -out ca.crt -days 90 -subj '/CN=Sentinel local test authority' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
issue() {
  dir=$1
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/$dir.key" -out "$dir.csr" -subj "/CN=$2"
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    "extendedKeyUsage=$3" "subjectAltName=$4" > "$dir.ext"
  openssl x509 -req -in "$dir.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "$dir/$dir.crt" -days 30 -extfile "$dir.ext"
  cp ca.crt "$dir/"
}
issue server localhost serverAuth 'DNS:localhost,IP:127.0.0.1'
issue agent node-1 clientAuth 'DNS:lab.local'
for file in admin.token viewer.token db.password; do
  openssl rand -hex 32 > "server/$file"
done
openssl verify -purpose sslserver -CAfile ca.crt server/server.crt
openssl verify -purpose sslclient -CAfile ca.crt agent/agent.crt
