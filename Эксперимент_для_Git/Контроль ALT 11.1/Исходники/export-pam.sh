#!/bin/bash
set -euo pipefail
export LC_ALL=C
out=/mnt/bos98-out
mountpoint -q "$out"
journalctl --merge _COMM=login --no-pager -o short-iso | grep -iE 'pam_sss.*authentication success.*administrator|session opened for user administrator' | tee "$out/pam-login.log"
