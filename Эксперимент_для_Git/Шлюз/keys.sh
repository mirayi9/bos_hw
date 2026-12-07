#!/bin/bash
set -euo pipefail
umask 077
cfg=/etc/bos98
out=/mnt/bos98-out
host=$(hostname -s)
mountpoint -q "$out"
install -d -m 750 "$cfg"
cd "$cfg"
case "${1:-}" in
  client)
    case "$host" in alt-station|alt-workstation) ;; *) exit 2 ;; esac
    for purpose in measure access; do
      openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host-$purpose" \
        -keyout "$purpose.key" -out "$out/$host-$purpose.csr"
    done
    ;;
  server)
    test "$host" = alt-server
    if [[ ! -e ca.key ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 14 -sha256 -subj '/CN=BOS98 lab CA' \
      -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
      -keyout ca.key -out ca.crt
    openssl req -new -newkey rsa:2048 -nodes -subj '/CN=alt-server.bos.test' \
      -keyout server.key -out server.csr
    printf 'subjectAltName=DNS:alt-server.bos.test\nextendedKeyUsage=serverAuth\n' > server.ext
    printf 'extendedKeyUsage=clientAuth\n' > client.ext
    fi
    test -s ca.crt
    test -s server.csr
    sign() {
      openssl x509 -req -in "$1" -CA ca.crt -CAkey ca.key -CAcreateserial \
        -days 14 -sha256 -out "$2" -extfile "$3"
    }
    if [[ ! -s server.crt ]]; then sign server.csr server.crt server.ext; fi
    cp ca.crt "$out/"
    for device in alt-station alt-workstation; do
      for purpose in measure access; do
        cn="$device-$purpose"
        openssl req -in "$out/$cn.csr" -verify -noout >/dev/null
        test "$(openssl req -in "$out/$cn.csr" -noout -subject -nameopt RFC2253)" = "subject=CN=$cn"
        if [[ ! -e "$out/$cn.crt" ]]; then sign "$out/$cn.csr" "$out/$cn.crt" client.ext; fi
      done
    done
    python3 - "$out" > devices.json <<'PY'
import hashlib, json, pathlib, ssl, sys
out=pathlib.Path(sys.argv[1])
devices={}
for device in ('alt-station','alt-workstation'):
    for purpose in ('measure','access'):
        raw=ssl.PEM_cert_to_DER_cert((out/f'{device}-{purpose}.crt').read_text())
        devices[hashlib.sha256(raw).hexdigest()]=[device,purpose]
print(json.dumps(devices,indent=2))
PY
    ;;
  install-client)
    for purpose in measure access; do
      install -m 0644 "$out/$host-$purpose.crt" "$cfg/$purpose.crt"
    done
    install -m 0644 "$out/ca.crt" "$cfg/ca.crt"
    install -d -m 0755 /opt/bos98
    install -m 0644 /mnt/bos98-src/client.py /opt/bos98/
    uid=$(id -u Administrator@bos.test)
    test "$uid" -gt 1000
    setfacl -m "u:$uid:--x" "$cfg"
    setfacl -m "u:$uid:r--" "$cfg/access.key"
    ;;
  *) exit 2 ;;
esac
