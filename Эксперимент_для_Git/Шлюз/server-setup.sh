#!/bin/bash
set -euo pipefail
umask 077
cd /etc/bos98
src=/mnt/bos98-src
test "$(hostname -s)" = alt-server
python3 -c 'import gssapi'
test ! -e http.keytab
if ! getent passwd bos98gate >/dev/null; then
  useradd -r -M -U -s /sbin/nologin bos98gate
fi
samba-tool user create bos98-http --random-password
samba-tool spn add HTTP/alt-server.bos.test bos98-http
samba-tool domain exportkeytab http.keytab --principal=HTTP/alt-server.bos.test
klist -k http.keytab
install -d -m 755 /opt/bos98
install -m 644 "$src/gateway.py" /opt/bos98/
install -m 644 "$src/policy.json" ./
chgrp bos98gate . http.keytab server.key server.crt ca.crt devices.json
chmod 0750 .
chmod 0640 http.keytab server.key server.crt ca.crt devices.json
chmod 0600 ca.key
install -m 644 "$src/bos98-gateway.service" /etc/systemd/system/
systemctl daemon-reload
systemctl start bos98-gateway
systemctl --no-pager status bos98-gateway
