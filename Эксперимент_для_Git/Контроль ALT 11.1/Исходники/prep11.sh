#!/bin/bash
set -euo pipefail
export LC_ALL=C
role=$1
case "$role" in a) num=20 ;; b) num=21 ;; *) exit 2 ;; esac
prefix=bos98-11$role
grep -q 'ALT Workstation 11.1 ' /etc/altlinux-release
device=$(ip -o link show | awk -F': ' '$2!="lo" {print $2}')
[[ "$device" =~ ^enp[0-9]+s[0-9]+$ ]]
[[ -d /mnt/bos98-iso ]] || mkdir -p /mnt/bos98-iso
mountpoint -q /mnt/bos98-iso || mount -o ro /dev/sr0 /mnt/bos98-iso
install -d /root/bos98-lists/partial
printf 'rpm file:/mnt/bos98-iso ALTLinux main\n' > /root/bos98-iso.list
opts=(-o Dir::Etc::SourceList=/root/bos98-iso.list -o Dir::Etc::SourceParts=- -o Dir::State::Lists=/root/bos98-lists)
apt-get "${opts[@]}" update
apt-get "${opts[@]}" -s install task-auth-ad-sssd | tee /root/bos98-iso-plan.log
grep -Eq '^0 upgraded, [0-9]+ newly installed, 0 removed' /root/bos98-iso-plan.log
apt-get "${opts[@]}" -y install task-auth-ad-sssd | tee /root/bos98-iso-applied.log
if [[ ! -e /root/bos98-new-machine-id ]]; then
  dbus-uuidgen > /etc/machine-id
  if [[ ! -L /var/lib/dbus/machine-id && -f /var/lib/dbus/machine-id ]]; then
    cp /etc/machine-id /var/lib/dbus/machine-id
  fi
  touch /root/bos98-new-machine-id
fi
sha256sum /etc/machine-id
hostnamectl set-hostname "$prefix.bos.test"
printf '192.168.77.%s %s.bos.test %s\n' "$num" "$prefix" "$prefix" >> /etc/hosts
ip link set "$device" up
ip -4 addr flush dev "$device" scope global
ip addr replace "192.168.77.$num/24" dev "$device"
printf 'search bos.test\nnameserver 192.168.77.10\n' > /etc/resolv.conf
systemctl start auditd
systemctl start chronyd
chronyc delete 192.168.77.10 || :
chronyc add server 192.168.77.10 iburst
chronyc burst 4/4
if [[ "$role" = a ]]; then aslr=2; else aslr=0; fi
sysctl -w "kernel.randomize_va_space=$aslr"
rpm -qa | LC_ALL=C sort > /root/bos98-l1-11.1.rpm
grep -q 'ALT Workstation 11.1 ' /etc/altlinux-release
date -Iseconds
hostname -f
ip -br -4 addr
uname -m
getconf _NPROCESSORS_ONLN
cat /etc/altlinux-release
systemctl is-active auditd
rpm -q wget branding-alt-workstation-release alterator-auth sssd-ad
system-auth status
net ads testjoin || :
test ! -e /etc/krb5.keytab && echo NO_KEYTAB
dig +short SRV _ldap._tcp.bos.test
dig +short SRV _kerberos._tcp.bos.test
