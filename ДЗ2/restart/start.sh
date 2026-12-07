#!/bin/bash
set -euo pipefail
export LC_ALL=C
export DZ2_OUT=/mnt/dz2/restart
export DZ2_BASE=/var/tmp/dz2-persistent
test "$(id -u)" -eq 0
test ! -e "$DZ2_BASE"
python3 -c 'import sqlite3'
for role in dz2pub dz2iso dz2check dz2ok dz2restore; do
  getent passwd "$role" >/dev/null
  passwd -S "$role"
done
install -d -m 755 /opt/dz2-persistent
install -m 644 "$DZ2_OUT"/{core,persistent,measure,restart_test}.py /opt/dz2-persistent/
cd /opt/dz2-persistent
python3 persistent.py serve > "$DZ2_OUT/measure-service.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in {1..50}; do
  if python3 persistent.py root ping 2>/dev/null | grep -q ready; then break; fi
  sleep .1
done
python3 measure.py | tee "$DZ2_OUT/results.txt"
python3 persistent.py root stop >/dev/null
wait "$server"
test ! -S "$DZ2_BASE/control"
trap - EXIT
python3 persistent.py export > "$DZ2_OUT/measure-journal.jsonl"
python3 restart_test.py | tee "$DZ2_OUT/restart-results.txt"
