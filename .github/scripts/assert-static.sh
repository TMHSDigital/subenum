#!/usr/bin/env bash
# Fails unless every binary given is statically linked, as the Linux release
# builds must be (CGO off); used by release-snapshot and release (#525).
#
#   assert-static.sh dist/subenum_linux_*/subenum
set -euo pipefail
if [ $# -eq 0 ]; then
  echo "assert-static.sh: no binaries given" >&2
  exit 1
fi
for f in "$@"; do
  file "$f"
  file "$f" | grep -q 'statically linked'
done
