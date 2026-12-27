#!/usr/bin/env bash
# deploy-all.sh - one command: containerlab fabric + AVD config + tests + telemetry + topology GUI
#
#   ./deploy-all.sh                 lab, telemetry (Grafana) and topology GUI
#   WITH_CI=1 ./deploy-all.sh       also Nautobot, GitLab and the runner (needs ~24 GB RAM)
#   CEOS_TAR=~/lab/cEOS64-lab-4.37.1F.tar.xz ./deploy-all.sh    if the image is not in /tmp
#
# Put lab.sh, gui.sh, telemetry.sh and this file in the same folder. Run as your normal user, not root.
# Safe to run again: finished steps are skipped or refreshed.
set -Eeuo pipefail
cd "$(dirname "$(readlink -f "$0")")"

G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
step(){ echo; echo "${G}######## $*${N}"; }
warn(){ echo "${Y}!!${N} $*" >&2; }
die(){ echo "${R}xx${N} $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] && die "Run as your normal user, not root."
for f in lab.sh gui.sh telemetry.sh; do [[ -f $f ]] || die "$f is missing from $(pwd)"; done
# files uploaded as root cannot be chmod-ed by a normal user, so take ownership first
sudo chown -R "$(id -un):$(id -gn)" . "${LAB_HOME:-$HOME/lab}" 2>/dev/null || true
chmod +x lab.sh gui.sh telemetry.sh 2>/dev/null || sudo chmod +x lab.sh gui.sh telemetry.sh

# lab.sh keeps its files in ~/lab, so the scripts live there too after the first run
LAB_HOME="${LAB_HOME:-$HOME/lab}"
mkdir -p "$LAB_HOME"
for f in lab.sh gui.sh telemetry.sh deploy-all.sh; do
  [[ "$(readlink -f "$f")" == "$(readlink -f "$LAB_HOME/$f")" ]] || cp -f "$f" "$LAB_HOME/$f"
done
cd "$LAB_HOME"
chmod +x lab.sh gui.sh telemetry.sh deploy-all.sh 2>/dev/null || true

mem_gb=$(awk '/MemTotal/{printf "%d", $2/1048576}' /proc/meminfo)
if [[ "${WITH_CI:-0}" == 1 && $mem_gb -lt 22 ]]; then
  warn "This VM has ${mem_gb} GB RAM. Fabric + telemetry + GitLab + Nautobot wants about 24 GB."
  warn "Continuing, but raise the VM memory in Proxmox if you see swapping or killed containers."
fi

sudo -v
( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) 2>/dev/null &

step "1/8  Prerequisites (Docker, containerlab, firewall ports)"
./lab.sh prereqs

step "2/8  cEOS image"
./lab.sh ceos

step "3/8  Generate lab files and build helper images"
./lab.sh files
./lab.sh images

step "4/8  Turn on gNMI in the AVD data"
./telemetry.sh enable || true

step "5/8  Start the fabric (spines, leaves, hosts, firewall, internet)"
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^clab-lab-leaf1$' || sudo docker ps --format '{{.Names}}' | grep -q '^clab-lab-leaf1$'; then
  echo "Lab is already running, skipping."
else
  ./lab.sh up
fi

step "6/8  Build and deploy the AVD configs, then test"
./lab.sh build
./lab.sh deploy
./lab.sh anta  || warn "ANTA reported failures. BGP may still be converging, re-run ./lab.sh anta in a minute."
./lab.sh test  || warn "Some data-path tests failed, see the output above."

step "7/8  Telemetry (gnmic, Prometheus, Grafana, exporter)"
./telemetry.sh start
sleep 20
./telemetry.sh check || warn "Some links in the telemetry chain are not up yet. Run ./telemetry.sh check again in a minute."

step "8/8  Topology GUI"
./gui.sh start || warn "GUI did not start, run ./gui.sh start by hand."

if [[ "${WITH_CI:-0}" == 1 ]]; then
  step "Extra  Nautobot, GitLab, runner"
  ./lab.sh nautobot
  ./lab.sh gitlab
  ./lab.sh runner || true
  ./lab.sh push   || warn "Push skipped, see the message above."
fi

ip=$(hostname -I | awk '{print $1}')
echo; echo "${G}======== Done ========${N}"
cat <<OUT
  Topology GUI   http://$ip:8088
  Grafana        http://$ip:3000     user admin, password: grep GRAFANA_PASSWORD $LAB_HOME/.env
  Prometheus     http://$ip:9090
$( [[ "${WITH_CI:-0}" == 1 ]] && echo "  GitLab         http://$ip:8929
  Nautobot       http://$ip:8080" || echo "  GitLab and Nautobot were skipped. Add them later with: ./lab.sh nautobot && ./lab.sh gitlab" )

  Daily:  ./lab.sh status   ./telemetry.sh check   ./lab.sh test
OUT
