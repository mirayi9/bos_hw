#!/bin/bash
set -euo pipefail
out=/mnt/bos98-out
mountpoint -q "$out"
name=$(hostname -s)
cp /root/bos98-baseline.txt "$out/"
if [[ "$name" != alt-server ]]; then
  cp /root/bos98-join.log "$out/"
  journalctl -b -u sssd --no-pager -o short-iso > "$out/sssd.log"
  journalctl -b _COMM=login --no-pager -o short-iso > "$out/pam-login.log"
else
  samba-tool computer list > "$out/ad-computers.txt"
  for c in ALT-STATION ALT-WORKSTATION; do
    samba-tool computer show "$c" --attributes=sAMAccountName,dNSHostName,whenCreated >> "$out/ad-computers.txt"
  done
  journalctl -b -u samba -u samba-ad-dc --no-pager -o short-iso > "$out/dc-journal.log"
fi
{
  date -Iseconds
  hostname -f
  cat /etc/altlinux-release
  uname -r
  ip -br -4 addr
  sha256sum /etc/machine-id
  cat /etc/resolv.conf
  chronyc tracking
  dig +short SRV _ldap._tcp.bos.test
  dig +short SRV _kerberos._tcp.bos.test
  systemctl is-active auditd || :
  sysctl kernel.randomize_va_space
  rpm -q wget
  if [[ "$name" != alt-server ]]; then
    system-auth status
    net ads testjoin
  fi
} | tee "$out/postjoin-state.txt"
