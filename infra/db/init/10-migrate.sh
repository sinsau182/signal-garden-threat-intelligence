#!/bin/sh
# Runs once, on first start of an empty volume: roles, then every app migration in order.
set -eu
psql -v ON_ERROR_STOP=1 -U postgres -d postgres \
  -v authenticator_password="$AUTHENTICATOR_PASSWORD" \
  -f /docker-entrypoint-initdb.d/00-supabase-roles.sql.tpl
for f in $(ls /migrations/*.sql | sort); do
  echo "applying $f"
  psql -v ON_ERROR_STOP=1 -U postgres -d postgres -f "$f"
done
psql -U postgres -d postgres -c "notify pgrst, 'reload schema'"
