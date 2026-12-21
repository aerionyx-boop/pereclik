#!/bin/sh
set -eu

if [ "$#" -lt 1 ]; then
  echo "Использование: prepare-server-tls.sh каталог [IPv4 ...]" >&2
  exit 2
fi
out=$1
shift
umask 077
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
chmod 700 "$out"

if ! mkdir "$out/.prepare.lock" 2>/dev/null; then
  echo "Подготовка сертификатов занята: $out/.prepare.lock" >&2
  exit 1
fi
scratch=$out/.prepare.lock
cleanup() {
  rm -f "$scratch/ca.cnf" "$scratch/ca.key" "$scratch/linea-ca.pem" \
    "$scratch/linea-ca.cer" "$scratch/server.ext" "$scratch/server.csr" \
    "$scratch/server.key" "$scratch/server.pem"
  rmdir "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for address do
  if ! printf '%s\n' "$address" | awk -F. '
    NF == 4 {
      for (i = 1; i <= 4; ++i)
        if ($i !~ /^[0-9]+$/ || length($i) > 3 || $i > 255) exit 1
      valid = 1
    }
    END { if (NR != 1 || !valid) exit 1 }
  '; then
    echo "Неверный IPv4-адрес для сертификата: $address" >&2
    exit 2
  fi
done
addresses=$(printf '%s\n' 127.0.0.1 "$@" | LC_ALL=C sort -u)
san=DNS:localhost
expected=DNS:localhost
for address in $addresses; do
  san="$san,IP:$address"
  expected="$expected,IPAddress:$address"
done

ca=$out/linea-ca.pem
ca_key=$out/ca.key
leaf=$out/server.pem
leaf_key=$out/server.key

compatible_key() {
  certificate_key=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null) || return 1
  private_key=$(openssl pkey -in "$2" -passin pass: -pubout 2>/dev/null) || return 1
  [ -n "$certificate_key" ] && [ "$certificate_key" = "$private_key" ]
}

if [ ! -e "$ca" ] && [ ! -e "$ca_key" ]; then
  cat > "$scratch/ca.cnf" <<'CONF'
[req]
distinguished_name = ca_name
x509_extensions = ca_extensions
prompt = no
[ca_name]
CN = Linea Local CA
[ca_extensions]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CONF
  echo "Создаю локальный центр сертификации «Переклика»." >&2
  openssl genrsa -out "$scratch/ca.key" 3072
  openssl req -new -x509 -config "$scratch/ca.cnf" -sha256 -days 3650 \
    -key "$scratch/ca.key" -out "$scratch/linea-ca.pem"
  mv "$scratch/ca.key" "$ca_key"
  mv "$scratch/linea-ca.pem" "$ca"
fi

if [ ! -f "$ca" ] || [ ! -f "$ca_key" ] ||
    ! openssl x509 -in "$ca" -noout -checkend 7776000 >/dev/null 2>&1 ||
    ! compatible_key "$ca" "$ca_key"; then
  echo "Локальный центр сертификации повреждён или близок к окончанию срока. Сохраните существующие файлы и проверьте $out." >&2
  exit 1
fi
chmod 600 "$ca_key"

current=
if [ -f "$leaf" ]; then
  current=$(openssl x509 -in "$leaf" -noout -text 2>/dev/null | awk '
    /X509v3 Subject Alternative Name:/ { getline; gsub(/[[:space:]]/, ""); print; exit }
  ')
fi
if [ "$current" != "$expected" ] || [ ! -f "$leaf_key" ] ||
    ! openssl x509 -in "$leaf" -noout -checkend 604800 >/dev/null 2>&1 ||
    ! openssl verify -purpose sslserver -CAfile "$ca" "$leaf" >/dev/null 2>&1 ||
    ! compatible_key "$leaf" "$leaf_key"; then
  cat > "$scratch/server.ext" <<EXT
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = $san
EXT
  echo "Выпускаю TLS-сертификат сервера для $san." >&2
  openssl genrsa -out "$scratch/server.key" 2048
  openssl req -new -subj '/CN=localhost' -key "$scratch/server.key" -out "$scratch/server.csr"
  serial=$(openssl rand -hex 16)
  openssl x509 -req -sha256 -days 90 -in "$scratch/server.csr" -extfile "$scratch/server.ext" \
    -CA "$ca" -CAkey "$ca_key" -set_serial "0x$serial" -out "$scratch/server.pem"
  openssl verify -purpose sslserver -CAfile "$ca" "$scratch/server.pem" >/dev/null
  mv "$scratch/server.key" "$leaf_key"
  mv "$scratch/server.pem" "$leaf"
fi
chmod 600 "$leaf_key"
openssl x509 -in "$ca" -outform DER -out "$scratch/linea-ca.cer"
mv "$scratch/linea-ca.cer" "$out/linea-ca.cer"
