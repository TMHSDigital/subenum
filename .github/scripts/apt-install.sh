#!/usr/bin/env bash
# Installs Debian packages on a CI runner, retrying the index update and the
# install together. A mirror whose index is briefly inconsistent answers
# "Package 'zsh' has no installation candidate" until the next update, which
# Acquire::Retries alone does not cover (#598). Used by the build and
# release-snapshot jobs for the completion and man page checks.
#
#   apt-install.sh <package>...
set -euo pipefail
attempts=3
for attempt in $(seq 1 "$attempts"); do
  if sudo apt-get -o Acquire::Retries=3 update -qq &&
    sudo apt-get -o Acquire::Retries=3 install -y -qq --no-install-recommends "$@"; then
    exit 0
  fi
  if [ "$attempt" -lt "$attempts" ]; then
    echo "apt-get attempt $attempt of $attempts failed; retrying in 15s" >&2
    sleep 15
  fi
done
echo "::error::could not install $* after $attempts attempts" >&2
exit 1
