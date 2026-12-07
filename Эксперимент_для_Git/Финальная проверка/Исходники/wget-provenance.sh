#!/bin/bash
export LC_ALL=C
cd /root/bos98-p03 || exit
cat apt-fetch.log
ls -l /var/cache/apt/archives/*wget* ./*.rpm
rpm -q alt-gpgkeys apt-conf-branch gnupg
rpm -ql alt-gpgkeys | grep -E 'p11|pubring|archive|gpg$' | head -n 40
ls -l /etc/apt
find /usr/share/apt /usr/share/alt-gpgkeys /etc/apt -iname '*key*' -o -iname '*.gpg'
rpm -qa 'gpg-pubkey*'
