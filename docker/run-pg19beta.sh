#!/usr/bin/env bash
# Build the extension against the source-built PG 19 Beta 1, run the regression
# suite, then specifically exercise the emit_log_hook ErrorData rewrite paths
# (item A-4) at runtime and confirm sensitive values are masked in the log.
set -euo pipefail

export PGSRC="${PGSRC:-/usr/local/pgsql}"
export PATH="${PGSRC}/bin:${PATH}"
export PG_CONFIG="${PGSRC}/bin/pg_config"
export PGDATA="/work/pgdata"
export PGPORT="${PGPORT:-55439}"
export PGHOST="/tmp"
export PGDATABASE="test_column_encrypt"

SRC=/work/src
rm -rf "${SRC}" && mkdir -p "${SRC}"
cp -a /workspace/. "${SRC}/"
cd "${SRC}"

echo "=== PostgreSQL version ==="
postgres --version

echo "=== Build + install extension ==="
make clean PG_CONFIG="${PG_CONFIG}" >/dev/null 2>&1 || true
make PG_CONFIG="${PG_CONFIG}"
make install PG_CONFIG="${PG_CONFIG}"

echo "=== initdb + start ==="
rm -rf "${PGDATA}" && initdb --no-locale -E UTF8 "${PGDATA}" >/dev/null
{
  echo "shared_preload_libraries = 'column_encrypt'"
  echo "unix_socket_directories = '${PGHOST}'"
  echo "port = ${PGPORT}"
  echo "log_statement = 'all'"
  echo "log_min_messages = 'log'"
  echo "log_min_error_statement = 'error'"
  echo "logging_collector = off"
} >> "${PGDATA}/postgresql.conf"

LOG="${PGDATA}/server.log"
pg_ctl -D "${PGDATA}" -l "${LOG}" -w start

createdb "${PGDATABASE}"
psql -d "${PGDATABASE}" -c "CREATE EXTENSION IF NOT EXISTS pgcrypto;" >/dev/null

echo "=== Regression suite (make installcheck) ==="
make installcheck PG_CONFIG="${PG_CONFIG}" PGDATABASE="${PGDATABASE}" || {
  echo "!!! regression failed; server log + diffs follow"
  cat "${LOG}"
  [ -f regression.diffs ] && cat regression.diffs
  exit 1
}

echo "=== A-4: emit_log_hook ErrorData rewrite verification ==="
psql -d "${PGDATABASE}" -v ON_ERROR_STOP=0 >/dev/null 2>&1 <<'SQL' || true
CREATE EXTENSION IF NOT EXISTS column_encrypt;
-- Force an error inside a sensitive function so the failing STATEMENT (which
-- contains the DEK + passphrase literals) is written to the server log. The
-- C emit_log_hook must rewrite the logged statement to mask the call.
SELECT encrypt.register_key('SUPERSECRET_DEK_VALUE_12345', 'SUPERSECRET_PASSPHRASE');
SQL

# Give the logger a moment to flush.
sleep 1

echo "--- scanning server log for leaked secrets ---"
LEAK=0
if grep -q "SUPERSECRET_DEK_VALUE_12345" "${LOG}"; then
  echo "FAIL: raw DEK literal leaked into server log"; LEAK=1
fi
if grep -q "SUPERSECRET_PASSPHRASE" "${LOG}"; then
  echo "FAIL: raw passphrase literal leaked into server log"; LEAK=1
fi
if grep -q "register_key([^)]*\*\*\*" "${LOG}" || grep -q "register_key(\.\.\.)" "${LOG}"; then
  echo "PASS: register_key(...) call was masked in the log"
fi

echo "--- relevant log lines (register_key) ---"
grep -n "register_key" "${LOG}" | head -20 || echo "(no register_key lines found in log)"

if [ "${LEAK}" -ne 0 ]; then
  echo "RESULT: emit_log_hook masking FAILED on PG 19 Beta 1"
  exit 1
fi

echo "RESULT: emit_log_hook ErrorData rewrite works on PG 19 Beta 1 (no secret leak)"
pg_ctl -D "${PGDATA}" -m fast stop >/dev/null 2>&1 || true
echo "=== DONE: PostgreSQL 19 Beta 1 verification succeeded ==="
