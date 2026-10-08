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
ssh -o ConnectTimeout=10 -o ControlMaster=yes -o ControlPersist=120 -S "$socket" "$host" \
  'mkdir -p ~/OdysseyFuzzer/src ~/OdysseyFuzzer/scripts ~/OdysseyFuzzer/targets ~/OdysseyFuzzer/known ~/OdysseyFuzzer/tests ~/OdysseyFuzzer/seeds'
trap 'ssh -S "$socket" -O exit "$host" >/dev/null 2>&1 || true' EXIT

rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/Makefile" "$host:OdysseyFuzzer/Makefile"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/src/" "$host:OdysseyFuzzer/src/"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/scripts/" "$host:OdysseyFuzzer/scripts/"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/targets/" "$host:OdysseyFuzzer/targets/"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/known/" "$host:OdysseyFuzzer/known/"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/tests/" "$host:OdysseyFuzzer/tests/"
rsync -a -e "ssh -S $socket -o BatchMode=yes" "$root/seeds/" "$host:OdysseyFuzzer/seeds/"
ssh -S "$socket" -o BatchMode=yes "$host" 'cd ~/OdysseyFuzzer && make -B test'
ssh -S "$socket" -o BatchMode=yes "$host" 'cd ~/OdysseyFuzzer && python3 -m unittest discover -s tests'
ssh -S "$socket" -o BatchMode=yes "$host" 'cd ~/OdysseyFuzzer && python3 scripts/known-regression.py list'
ssh -S "$socket" -o BatchMode=yes "$host" "cd ~/OdysseyFuzzer && ./build/odyssey-fuzz scan --class $class --type-max $type"
ssh -S "$socket" -o BatchMode=yes "$host" \
  "cd ~/OdysseyFuzzer && mkdir -p runs && run_dir=\$(mktemp -d runs/remote-smoke-iokit.XXXXXXXX) && printf 'IOKit workdir=%s\n' \"\$run_dir\" && ./build/odyssey-fuzz fuzz --class $class --type $type --duration 10 --workers 1 --selector-max 64 --max-bytes 256 --checkpoint-every 1 --workdir \"\$run_dir\""
ssh -S "$socket" -o BatchMode=yes "$host" \
  'cd ~/OdysseyFuzzer && run_dir=$(mktemp -d runs/remote-smoke-imageio.XXXXXXXX) && printf "ImageIO workdir=%s\n" "$run_dir" && ./build/odyssey-imageio fuzz --duration 10 --iterations 64 --workdir "$run_dir"'
