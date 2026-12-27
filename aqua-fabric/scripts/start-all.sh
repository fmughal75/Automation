#!/usr/bin/env bash
# start-all.sh - bring the whole home lab back after a reboot, in order. Run as labuser, not root.
#   GPU_USER=user ./start-all.sh
# Needs in this folder: lab.sh deploy-all.sh idp.sh aquafw.sh console.sh and the cEOS image.
set -Eeuo pipefail
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
[[ $EUID -ne 0 ]] || { echo "Run this as labuser, not root." >&2; exit 1; }
export GPU_USER="${GPU_USER:-user}"
if [[ -z "${CEOS_TAR:-}" ]]; then
  f=$(ls -1 "$PWD"/cEOS64-lab-*.tar.xz 2>/dev/null | tail -1 || true)
  [[ -n "$f" ]] && export CEOS_TAR="$f"
fi

say "Kernel $(uname -r)"
if ! lsmod | grep -qw sch_netem; then
  sudo modprobe sch_netem 2>/dev/null && say "netem loaded" || echo "!!  netem is not available on this kernel, 'degrade' will not work (fail and heal still do)" >&2
fi

# After a reboot the containerlab containers can still exist but not run. deploy-all.sh cannot deploy over them.
if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -q '^clab-lab-' && ! docker ps --format '{{.Names}}' | grep -q '^clab-lab-leaf1$'; then
  say "Old lab containers exist but are not running, removing them first"
  ./lab.sh down
fi

say "1/5 Lab, telemetry and topology GUI (deploy-all.sh)"
./deploy-all.sh

say "2/5 Active Directory and RADIUS (idp.sh)"
./idp.sh up
./idp.sh test || echo "!!  identity test reported a problem, check ./idp.sh logs" >&2

say "3/5 AQUA-FW in line on both firewalls"
./aquafw.sh fw-install
./aquafw.sh fw-test || echo "!!  fw-test reported a problem, check ./aquafw.sh fw-logs" >&2

say "4/5 Security tags on (no tag = drop)"
./aquafw.sh sgt-on

# only after ./ips.sh install: intrusion prevention and malware checks on both firewalls, in the mode they were in
if [[ -s fabric/data/ips/mode && "$(cat fabric/data/ips/mode)" != off ]]; then
  say "4b/5 Intrusion prevention on both firewalls (ips.sh)"
  ./fabric/ips.sh start || echo "!!  Intrusion prevention did not start, traffic goes on without it. Try ./fabric/ips.sh start" >&2
fi
[[ ! -s clab/aqua-routes.txt ]] || ./fabric/fabric.sh routes || echo "!!  Routes to added subnets are missing, run ./fabric/fabric.sh routes" >&2

say "5/5 SD-WAN and the glass pane"
./console.sh up
./console.sh status
echo
say "Open the dashboard and sign in as labuser. Same sequence after every reboot: ./start-all.sh"
