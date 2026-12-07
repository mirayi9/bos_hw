#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 077
host=$(hostname -s)
out=/mnt/bos98-final-out
src=/mnt/bos98-final-src
backup=/root/bos98-config-backup
mountpoint -q "$out"
test -f /etc/chrony.conf
test ! -L /etc/chrony.conf
install -d "$backup"
if [[ ! -e "$backup/chrony.conf" ]]; then cp -a /etc/chrony.conf "$backup/chrony.conf"; fi
temp=$(mktemp)
trap 'rm -f -- "$temp"' EXIT
case "$host" in
  alt-server)
    if grep -Eq '^[[:space:]]*(allow|deny|bindaddress|binddevice|port)[[:space:]]' "$backup/chrony.conf"; then
      echo 'Unexpected existing NTP listener policy. Review backup.' >&2
      exit 1
    fi
    cat "$backup/chrony.conf" > "$temp"
    printf '\n# BOS98. Serve the two clients only on the private segment.\nbindaddress 192.168.77.10\nallow 192.168.77.20/32\nallow 192.168.77.21/32\n' >> "$temp"
    ;;
  alt-station|alt-workstation)
    awk '$1 !~ /^(server|pool|peer|sourcedir|port)$/' "$backup/chrony.conf" > "$temp"
    if grep -Eq '^[[:space:]]*(include|confdir)[[:space:]]' "$temp"; then
      echo 'Included chrony config requires review for competing sources.' >&2
      exit 1
    fi
    printf '\n# BOS98. Domain time source; client does not serve NTP.\nserver 192.168.77.10 iburst\nport 0\n' >> "$temp"
    ;;
  *) exit 2 ;;
esac
chronyd -p -f "$temp"
install -m 644 "$temp" /etc/chrony.conf
systemctl enable chronyd
if [[ "$host" == alt-server ]]; then
  unit=/etc/systemd/system/bos98-gateway.service
  if [[ ! -e "$backup/bos98-gateway.service" ]]; then cp -a "$unit" "$backup/bos98-gateway.service"; fi
  install -m 644 "$src/bos98-gateway.service" "$unit"
  systemctl daemon-reload
  systemctl enable bos98-gateway
  cmp "$unit" "$src/bos98-gateway.service"
  systemctl is-enabled bos98-gateway
fi
echo CONFIG_READY
cat /proc/sys/kernel/random/boot_id | tee "$out/boot.before"
cp /etc/chrony.conf "$out/chrony.conf"
cmp /etc/chrony.conf "$out/chrony.conf"
