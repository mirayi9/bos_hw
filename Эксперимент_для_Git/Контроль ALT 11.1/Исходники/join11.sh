#!/bin/bash
set -u
export LC_ALL=C
out=/mnt/bos98-out
mountpoint -q "$out" || exit 3
name=$(hostname -s)
case "$name" in bos98-11a|bos98-11b) ;; *) exit 2 ;; esac
klist -s || exit 4
{
 date -Iseconds
 hostname -f
 cat /etc/altlinux-release
 system-auth status
 systemctl is-active auditd
 sysctl kernel.randomize_va_space
 rpm -q wget
 ip -br -4 addr
 chronyc sources -n
 dig +short SRV _ldap._tcp.bos.test
} | tee "$out/join-baseline.txt"
system-auth write ad bos.test "$name" BOS Administrator 2>&1 | tee "$out/join.log"
rc=${PIPESTATUS[0]}
printf 'join_rc=%s\n' "$rc" | tee -a "$out/join.log"
(( rc==0 )) || exit "$rc"
{
  system-auth status
  net ads testjoin
  hostname -f
  date -Iseconds
} | tee "$out/after.txt"
cp /root/bos98-l1-11.1.rpm "$out/"
cmp /root/bos98-l1-11.1.rpm "$out/bos98-l1-11.1.rpm"
