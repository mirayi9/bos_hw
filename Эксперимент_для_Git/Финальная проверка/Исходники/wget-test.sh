#!/bin/bash
set -euo pipefail
export LC_ALL=C
test "$(hostname -s)" = alt-workstation
out=/mnt/bos98-final-out
dir=/root/bos98-p03
umask 077
install -d "$dir"
cd "$dir"
old=wget-1.24.5-alt4.x86_64.rpm
current=wget-1.25.0-alt6.x86_64.rpm
verify() {
  test -s "$1"
  keyring=/usr/lib/alt-gpgkeys/pubring.gpg
  test -s "$keyring"
  db=$dir/verification-rpmdb
  install -d -m 700 "$db"
  rpm --dbpath "$db" --initdb
  diagnostics=$(rpm -Kv "$1" 2>&1 || :)
  mapfile -t ids < <(printf '%s\n' "$diagnostics" | sed -nE 's/.*Signature, key ID ([[:xdigit:]]+):.*/\1/p' | sort -u)
  [[ ${#ids[@]} -eq 1 ]]
  gpg --batch --no-default-keyring --keyring "$keyring" --fingerprint "${ids[0]}"
  gpg --batch --no-default-keyring --keyring "$keyring" --armor --export "${ids[0]}" > verification-public.key
  test -s verification-public.key
  rpm --dbpath "$db" --import verification-public.key
  rpm --dbpath "$db" -Kv "$1" | tee "$1.signature"
  grep -Ei 'signature.*:[[:space:]]*OK[[:space:]]*$' "$1.signature"
  ! grep -Eiq 'NOKEY|NOT OK|BAD' "$1.signature" || return 1
}
fetch() {
  for url in "$@"; do
    echo "$url"
    if curl --proto '=https' --proto-redir '=https' -fLsS --max-time 12 -o "$pkg.part" "$url"; then
      mv "$pkg.part" "$pkg"
      return
    fi
  done
  return 1
}
case "${1:-}" in
  prepare)
    rpm -q wget
    rpm -qa | LC_ALL=C sort > before.rpm-list
    apt-get check
    apt-cache policy wget
    base=https://ftp.altlinux.org/pub/distributions/archive/p11/date/2024/10/15/x86_64
    pkg=$old
    if [[ ! -s "$pkg" ]]; then
      fetch "$base/RPMS.classic/$old" \
        "https://git.altlinux.org/tasks/archive/done/_350/358576/build/100/x86_64/rpms/$old" \
        "https://git.altlinux.org/tasks/358576/build/100/x86_64/rpms/$old" || :
    fi
    pkg=$current
    if [[ ! -s "$pkg" ]]; then
      shopt -s nullglob
      candidates=(/var/cache/apt/archives/wget_1.25.0-alt6*.rpm)
      if [[ ${#candidates[@]} -eq 1 ]]; then
        cp "${candidates[0]}" "$pkg"
      else
        fetch "https://ftp.altlinux.org/pub/distributions/ALTLinux/p11/branch/x86_64/RPMS.classic/$current" \
          "https://download.basealt.ru/pub/distributions/ALTLinux/p11/branch/files/x86_64/RPMS/$current" || :
      fi
    fi
    verify "$old"
    verify "$current"
    [[ "$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$old")" == "$old" ]]
    [[ "$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$current")" == "$current" ]]
    rpm -U --test --oldpackage "$old"
    rpm -U --test --replacepkgs "$current"
    echo TRANSACTIONS_OK
    ;;
  downgrade)
    verify "$old"
    verify "$current"
    rpm -U --test --oldpackage "$old"
    rpm -U --oldpackage "$old"
    rpm -q wget
    apt-get check
    rpm -qa | LC_ALL=C sort > during.rpm-list
    ;;
  restore)
    verify "$current"
    rpm -U --test "$current"
    rpm -U "$current"
    rpm -q wget
    apt-get check
    rpm -qa | LC_ALL=C sort > after.rpm-list
    cmp before.rpm-list after.rpm-list
    echo BASELINE_RESTORED
    ;;
  *) exit 2 ;;
esac
date -Iseconds
