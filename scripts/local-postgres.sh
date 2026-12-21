if [ -z "${PEREKLIK_PG_BIN:-}" ]; then
  for candidate in /opt/homebrew/opt/postgresql@18/bin /usr/local/opt/postgresql@18/bin; do
    if [ -x "$candidate/pg_ctl" ]; then
      PEREKLIK_PG_BIN=$candidate
      break
    fi
  done
fi
if [ -n "${PEREKLIK_PG_BIN:-}" ]; then
  PATH="$PEREKLIK_PG_BIN:$PATH"
fi
for program in initdb pg_ctl psql createdb; do
  if ! command -v "$program" >/dev/null 2>&1; then
    echo "Требуется PostgreSQL. Установи его и укажи каталог bin через PEREKLIK_PG_BIN." >&2
    exit 1
  fi
done

umask 077
postgres_dir="$PWD/server/data/postgres"
socket_dir="$PWD/server/data/pgsocket"
if [ "$(/usr/bin/printf '%s' "$socket_dir" | /usr/bin/wc -c)" -gt 85 ]; then
  echo "Путь к проекту слишком длинный для локального сокета PostgreSQL." >&2
  exit 1
fi
mkdir -p "$socket_dir"
chmod 700 "$socket_dir"
if [ ! -f "$postgres_dir/PG_VERSION" ]; then
  initdb -D "$postgres_dir" --auth-local=peer --auth-host=scram-sha-256 --encoding=UTF8 --locale=C > /dev/null
fi
if ! pg_ctl -D "$postgres_dir" status >/dev/null 2>&1; then
  pg_ctl -D "$postgres_dir" -l "$postgres_dir/server.log" -o "-c listen_addresses='' -k '$socket_dir'" -w start >/dev/null
fi

export PGHOST="$socket_dir"
export PGPORT=5432
export PGDATABASE=pereklik
export PGUSER="$(id -un)"
if [ "$(psql -XAt -d postgres -v ON_ERROR_STOP=1 -c "SELECT 1 FROM pg_database WHERE datname = 'pereklik'")" != 1 ]; then
  createdb pereklik
fi
