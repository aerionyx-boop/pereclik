#!/bin/sh
set -eu

psql -X --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v ON_ERROR_STOP=1 <<'SQL'
\getenv app_password PEREKLIK_DB_PASSWORD
CREATE ROLE pereklik LOGIN PASSWORD :'app_password';
ALTER DATABASE pereklik OWNER TO pereklik;
SQL
