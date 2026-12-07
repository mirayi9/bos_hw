#!/bin/bash
set -euo pipefail
out=/mnt/bos98-out
mountpoint -q "$out"
if [[ "$(hostname -s)" == alt-server ]]; then
  journalctl -u bos98-gateway --no-pager -o cat > "$out/gateway-server.log"
  journalctl -t samba --no-pager -o short-iso -b > "$out/samba-journal.log"
  (systemctl is-active bos98-gateway; ss -ltn | grep 18443; cat /etc/bos98/policy.json;
   stat -c '%U %G %a %n' /etc/bos98/{policy.json,devices.json,http.keytab,server.key,ca.key}
   samba-tool spn list bos98-http) | tee "$out/gateway-review.txt"
  cp /etc/bos98/devices.json "$out/public-certificate-map.json"
else
  user_home=$(getent passwd Administrator@bos.test | cut -d: -f6)
  test -n "$user_home"
  cp "$user_home/bos98-access.log" "$out/"
  cp /root/bos98-report.log "$out/"
  getfacl -p /etc/bos98/{access.key,measure.key} > "$out/gateway-acl.txt"
  { date -Iseconds; chronyc tracking; chronyc sources -n; } > "$out/final-clock.txt"
fi
