#!/bin/sh
set -eu
if [ -z "${REQUESTS_CA_BUNDLE:-}" ]; then
    REQUESTS_CA_BUNDLE="$(mkcert -CAROOT)/rootCA.pem"
    export REQUESTS_CA_BUNDLE
fi
openssl verify -CAfile "$REQUESTS_CA_BUNDLE" -verify_hostname localhost certs/cert.pem
export PATH="$(pg_config --bindir):$PATH"
PGHOST=$(mktemp -d "$PWD/.netaudit-test.XXXXXX")
export PGHOST
export PGUSER=postgres PGDATABASE=na_test PGPORT=5432
trap 'pg_ctl -D "$PGHOST/data" -m fast stop >/dev/null || true; rm -rf "$PGHOST"' EXIT
initdb -U postgres -A trust -D "$PGHOST/data" --no-locale -E UTF8 >/dev/null
pg_ctl -D "$PGHOST/data" -l "$PGHOST/log" -o "-k $PGHOST -c listen_addresses=''" start
createdb na_test
export NETAUDIT_ADMIN=na_manager NETAUDIT_APP_ROLE=na_app NETAUDIT_READER=na_reader
export NETAUDIT_ADMIN_PASSWORD=test NETAUDIT_APP_PASSWORD=test NETAUDIT_READER_PASSWORD=test
psql -Xq -v ON_ERROR_STOP=1 -f sql/schema.sql -f sql/roles.sql
python3 tests/multiuser.py
