#!/bin/bash
set -euo pipefail
export LC_ALL=C
export DZ2_OUT=/mnt/dz2-extra/out
export DZ2_BASE=/var/tmp/dz2-file-transitions
test "$(id -u)" -eq 0
test ! -e "$DZ2_BASE"
test ! -e "$DZ2_OUT/ledger.jsonl"
work=$(mktemp -d /var/tmp/dz2-timing-src.XXXXXX)
chmod 755 "$work"
install -m 644 /mnt/dz2-extra/{core,persistent,experiment}.py "$work/"
cd "$work"
for n in user dz2pub dz2iso dz2check dz2ok dz2restore; do getent passwd "$n"; done
python3 -c 'import sqlite3'
cat /proc/sys/kernel/random/boot_id > "$DZ2_OUT/boot-id.txt"
python3 persistent.py serve > "$DZ2_OUT/service.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in {1..50}; do
  if python3 persistent.py root ping 2>/dev/null | grep -q ready; then break; fi
  sleep .1
done
python3 experiment.py | tee "$DZ2_OUT/results.txt"
python3 persistent.py root stop
wait "$server"
test ! -S "$DZ2_BASE/control"
trap - EXIT
python3 persistent.py export > "$DZ2_OUT/journal.jsonl"
sha256sum core.py persistent.py experiment.py > "$DZ2_OUT/guest-sources.sha256"
