#!/bin/sh
set -eu
cd "$(dirname "$0")"

app=build/Linea.app/Contents/MacOS/Linea
if [ ! -x "$app" ]; then
  echo "Сначала соберите приложение по инструкции в README.md."
  exit 1
fi

for root in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
  if [ -f "$root/lib/libssl.3.dylib" ]; then
    export DYLD_LIBRARY_PATH="$root/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
    break
  fi
done

exec "$app" "$@"
