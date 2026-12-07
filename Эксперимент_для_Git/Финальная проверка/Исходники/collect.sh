#!/bin/bash
set -euo pipefail
export LC_ALL=C
host=$(hostname -s)
out=/mnt/bos98-final-out
stage=/root/bos98-final-evidence
mountpoint -q "$out"
install -d -m 700 "$stage"
copy_checked() {
  local src=$1 name=${2:-$(basename "$1")}
  [[ -f "$src" && ! -L "$src" ]]
  cp "$src" "$out/$name"
  cmp "$src" "$out/$name"
  printf '%s  %s\n' "$(sha256sum "$src" | cut -d' ' -f1)" "$name" >> "$out/$phase.sha256"
}
phase=${1:-}
case "$phase" in before|after) ;; *) exit 2 ;; esac
: > "$out/$phase.sha256"
if [[ "$host" == alt-server ]]; then
  LC_ALL=C journalctl -b -u bos98-gateway -o cat --no-pager > "$stage/gateway-$phase.log"
  copy_checked "$stage/gateway-$phase.log"
  copy_checked /etc/systemd/system/bos98-gateway.service
elif [[ "$host" == alt-station || "$host" == alt-workstation ]]; then
  user_home=$(getent passwd Administrator@bos.test | cut -d: -f6)
  test -n "$user_home"
  if [[ "$phase" == before && "$host" == alt-workstation ]]; then
    for name in p01-deny p01-fix p03-deny p03-fix; do
      if [[ -f "$user_home/bos98-$name.log" ]]; then copy_checked "$user_home/bos98-$name.log"; fi
    done
    for name in before during after; do
      src=/root/bos98-p03/$name.rpm-list
      if [[ -f "$src" ]]; then copy_checked "$src"; fi
    done
  fi
  if [[ "$phase" == after ]]; then
    journalctl -b _COMM=login --no-pager -o short-iso > "$stage/pam-after.log"
    copy_checked "$stage/pam-after.log"
    if [[ -f "$user_home/bos98-after-reboot.log" ]]; then
      copy_checked "$user_home/bos98-after-reboot.log"
    fi
  fi
else
  exit 2
fi
if [[ "$phase" == after ]]; then
  cat /proc/sys/kernel/random/boot_id > "$stage/boot.after"
  copy_checked "$stage/boot.after"
  ! cmp -s "$out/boot.before" "$out/boot.after" || exit 3
  {
    date -Iseconds
    cat "$stage/boot.after"
    systemctl is-active chronyd
    systemctl is-enabled chronyd
    chronyc tracking
    chronyc sources -n
    timedatectl show -p NTPSynchronized
    dig +short SRV _ldap._tcp.bos.test
    dig +short SRV _kerberos._tcp.bos.test
    if [[ "$host" == alt-server ]]; then
      systemctl is-active bos98-gateway samba
      systemctl is-enabled bos98-gateway
      chronyc accheck 192.168.77.20
      chronyc accheck 192.168.77.21
      chronyc accheck 10.0.2.2 || :
      ss -lunt | grep -E ':123[[:space:]]|:18443[[:space:]]'
      samba-tool computer list
    else
      system-auth status
      net ads testjoin
      systemctl is-active auditd
      cat /proc/sys/kernel/randomize_va_space
      rpm -q wget
    fi
  } > "$stage/postboot.txt"
  copy_checked "$stage/postboot.txt"
  cat "$stage/postboot.txt"
fi
copy_checked /etc/chrony.conf
