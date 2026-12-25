#!/usr/bin/env bash
# Local prerequisite checks only. No downloads, credentials or remote operations.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

for tool in git ssh; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing prerequisite: %s\n' "$tool" >&2
    exit 1
  fi
done
python_bin=''
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -I -B -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    python_bin=$candidate
    break
  fi
done
if [[ -z "$python_bin" ]]; then
  printf '%s\n' 'Python 3.9+ required.' >&2
  exit 1
fi
printf '%s\n' 'Found git, ssh and Python 3.9+.'
if command -v socat >/dev/null 2>&1; then
  printf '%s\n' 'Found socat. CONNECT support has not been verified.'
else
  printf '%s\n' 'Optional socat missing. Review docs/cloud.md before using SSH over CONNECT.'
fi
"$python_bin" -E -s -B -m unittest discover -s tests -v
printf '%s\n' 'Offline checks passed. VPN, reachability and SSH authentication remain unverified.'
