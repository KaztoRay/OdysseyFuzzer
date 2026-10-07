#!/bin/bash
set -euo pipefail

if (( $# < 3 )); then
  echo "Usage: $0 SSH_HOST IOKIT_CLASS OPEN_TYPE" >&2
  exit 2
fi

host=$1
class=$2
type=$3
if [[ ! $class =~ ^[A-Za-z_][A-Za-z0-9_]*$ || ! $type =~ ^[0-9]+$ ]]; then
  echo "Invalid class or open type" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
socket="/tmp/odyssey-ssh-$$.sock"
umask 077

# The first connection can prompt for a password. Later commands reuse it.
ssh -o ControlMaster=yes -o ControlPersist=120 -S "$socket" "$host" \
  'mkdir -p ~/OdysseyFuzzer/src ~/OdysseyFuzzer/scripts ~/OdysseyFuzzer/targets'
trap 'ssh -S "$socket" -O exit "$host" >/dev/null 2>&1 || true' EXIT

rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/Makefile" "$host:OdysseyFuzzer/Makefile"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/src/" "$host:OdysseyFuzzer/src/"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/scripts/collect-panics.py" "$host:OdysseyFuzzer/scripts/collect-panics.py"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/scripts/campaign.py" "$host:OdysseyFuzzer/scripts/campaign.py"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/targets/" "$host:OdysseyFuzzer/targets/"
ssh -S "$socket" -o BatchMode=yes "$host" 'cd ~/OdysseyFuzzer && make test'
ssh -S "$socket" -o BatchMode=yes "$host" "cd ~/OdysseyFuzzer && ./build/odyssey-fuzz scan --class $class --type-max $type"
ssh -S "$socket" -o BatchMode=yes "$host" "cd ~/OdysseyFuzzer && ./build/odyssey-fuzz fuzz --class $class --type $type --duration 10 --workers 1 --selector-max 64 --max-bytes 256 --checkpoint-every 1"
