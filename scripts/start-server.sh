#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

prepare_only=false
import_legacy=false
if [ "$#" -eq 1 ] && [ "$1" = "--prepare-tls" ]; then
  prepare_only=true
elif [ "$#" -eq 1 ] && [ "$1" = "--import-legacy" ]; then
  import_legacy=true
elif [ "$#" -ne 0 ]; then
  echo "Использование: start-server.sh [--prepare-tls | --import-legacy]" >&2
  exit 2
fi

if [ "$prepare_only" = false ] && [ ! -x build/linea-server ]; then
  echo "Сначала соберите цель linea-server по инструкции в README.md." >&2
  exit 1
fi
if [ "$import_legacy" = true ]; then
  if [ -z "${PEREKLIK_DATABASE_URL:-}" ] && [ -z "${PGHOST:-}" ]; then
    . ./scripts/local-postgres.sh
  fi
  exec build/linea-server --import-legacy server/data/chat.dat
fi

addresses=$(
  for interface in en0 en1; do
    /sbin/ifconfig "$interface" 2>/dev/null | awk '$1 == "inet" { print $2 }'
  done | LC_ALL=C sort -u
)
tls_dir=server/data/tls
sh scripts/prepare-server-tls.sh "$tls_dir" $addresses
ca=$tls_dir/linea-ca.pem

echo "На Mac: https://127.0.0.1:8787/"
for address in $addresses; do
  echo "В той же сети: https://$address:8787/"
done
echo "Публичный сертификат для приложения: $PWD/$ca"
echo "Публичный сертификат для устройств: $PWD/$tls_dir/linea-ca.cer"
openssl x509 -in "$ca" -noout -fingerprint -sha256
if [ "$prepare_only" = true ]; then
  exit 0
fi

probe() {
  curl -q --silent --noproxy '*' --cacert "$ca" --max-time 2 --dump-header - --output /dev/null "$@" |
    awk 'tolower($1) == "server:" && $2 ~ /^LocalChat\r?$/ { found = 1 } END { exit !found }'
}
if probe 'https://127.0.0.1:8787/'; then
  for address in $addresses; do
    if ! probe --connect-to "$address:8787:127.0.0.1:8787" "https://$address:8787/"; then
      echo "Сервер ещё использует прежний сертификат. Остановите его и запустите «Переклик» заново." >&2
      exit 1
    fi
  done
  echo "HTTPS-сервер «Переклика» уже запущен."
  exit 0
fi

for prefix in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
  if [ -f "$prefix/lib/libssl.3.dylib" ] && [ -f "$prefix/lib/libcrypto.3.dylib" ]; then
    export DYLD_LIBRARY_PATH="$prefix/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
    break
  fi
done
if [ -z "${PEREKLIK_DATABASE_URL:-}" ] && [ -z "${PGHOST:-}" ]; then
  . ./scripts/local-postgres.sh
  if [ -s server/data/chat.dat ]; then
    build/linea-server --import-legacy server/data/chat.dat --if-empty
  fi
fi
exec build/linea-server --port 8787 --cert "$tls_dir/server.pem" --key "$tls_dir/server.key"
