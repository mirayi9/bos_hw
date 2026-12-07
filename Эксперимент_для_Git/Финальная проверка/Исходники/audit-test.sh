#!/bin/bash
set -euo pipefail
export LC_ALL=C
test "$(hostname -s)" = alt-workstation
dir=/run/systemd/system/auditd.service.d
override=$dir/95-bos98-test.conf
case "${1:-}" in
  stop)
    systemctl is-active --quiet auditd
    test ! -e "$override"
    install -d "$dir"
    printf '[Unit]\nRefuseManualStop=no\n' > "$override"
    systemctl daemon-reload
    systemctl stop auditd
    ;;
  restore)
    systemctl start auditd
    if [[ -f "$override" ]]; then rm -- "$override"; fi
    systemctl daemon-reload
    systemctl is-active --quiet auditd
    ;;
  *) exit 2 ;;
esac
date -Iseconds
systemctl show auditd -p ActiveState -p RefuseManualStop
auditctl -s
sysctl kernel.randomize_va_space
rpm -q wget
