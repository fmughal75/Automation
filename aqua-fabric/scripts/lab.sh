#!/usr/bin/env bash
# =============================================================================
# lab.sh - one-script home lab for Oracle Linux 9
#
#   containerlab + Arista cEOS EVPN-VXLAN fabric (2 spines, 2 leaves, 2 hosts)
#   + core firewall (fw1, nftables) + "internet" node (inet1)
#   + AVD (build/deploy) + ANTA (post-checks)
#   + Nautobot + GitLab CE + GitLab Runner
#
# Usage:   ./lab.sh all          do everything, in order
#          ./lab.sh help         list the individual steps
#
# Run as your normal user (not root). It uses sudo where needed.
# Everything lives under ~/lab (override with LAB_HOME=/path).
# =============================================================================
set -Eeuo pipefail

SELF="$(readlink -f "$0")"
ORIG_ARGS=("$@")

LAB_HOME="${LAB_HOME:-$HOME/lab}"
ENV_FILE="$LAB_HOME/.env"
AVD_VERSION="${AVD_VERSION:-5.7.2}"
NODE_IMAGE="lab-node:1.0"
NAUTOBOT_IMAGE="${NAUTOBOT_IMAGE:-networktocode/nautobot:latest}"
GITLAB_IMAGE="${GITLAB_IMAGE:-gitlab/gitlab-ce:latest}"
RUNNER_IMAGE="${RUNNER_IMAGE:-gitlab/gitlab-runner:latest}"
LAB_USER="${LAB_USER:-labuser}"           # the normal GitLab account created for you
GL_URL="http://127.0.0.1:8929"
PROJECT_NAME="avd-lab"
TOPO="$LAB_HOME/clab/topology.clab.yml"
MGMT_IPS="172.20.20.11 172.20.20.12 172.20.20.21 172.20.20.22"

# ---------------------------------------------------------------- helpers ----
log()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m!!  %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31mxx  %s\033[0m\n' "$*" >&2; exit 1; }
rand() { openssl rand -base64 64 | tr -dc 'A-Za-z0-9' | head -c "${1:-20}"; }
my_ip() { hostname -I | awk '{print $1}'; }

ceos_tag() {
  if [ -n "${CEOS_TAG:-}" ]; then echo "$CEOS_TAG"; return; fi
  [ -f "$LAB_HOME/.ceos_tag" ] && cat "$LAB_HOME/.ceos_tag" && return
  die "cEOS tag unknown. Run: ./lab.sh ceos   (looks for /tmp/cEOS64-lab-*.tar.xz)"
}

init_env() {
  mkdir -p "$LAB_HOME"
  if [ ! -f "$ENV_FILE" ]; then
    ( umask 077
      cat > "$ENV_FILE" <<EOF
GITLAB_ROOT_PASSWORD=$(rand 24)
GITLAB_USER_PASSWORD=$(rand 24)
NAUTOBOT_ADMIN_PASSWORD=$(rand 20)
NAUTOBOT_API_TOKEN=$(openssl rand -hex 20)
NAUTOBOT_SECRET_KEY=$(rand 50)
NAUTOBOT_DB_PASSWORD=$(rand 20)
NAUTOBOT_REDIS_PASSWORD=$(rand 20)
EOF
    )
    echo "  created $ENV_FILE (mode 600) with generated passwords"
  fi
  set -a; . "$ENV_FILE"; set +a
}

ensure_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is not installed. Run: $0 prereqs"
  docker info >/dev/null 2>&1 && return 0
  # Just added to the docker group? Re-run this command under the new group.
  if [ -z "${LAB_REEXEC:-}" ] && getent group docker | grep -qw "$USER"; then
    export LAB_REEXEC=1
    exec sg docker -c "$(printf '%q ' "$SELF" "${ORIG_ARGS[@]}")"
  fi
  die "Cannot talk to Docker. Try: sudo systemctl start docker"
}

# put <relative-path> [mode]   content comes from stdin; keeps existing files unless FORCE=1
put() {
  local f="$LAB_HOME/$1"
  mkdir -p "$(dirname "$f")"
  if [ -e "$f" ] && [ "${FORCE:-0}" != 1 ]; then cat >/dev/null; echo "  keep   $1"; return; fi
  sed -e "s|@@CEOS_TAG@@|$(ceos_tag)|g" \
      -e "s|@@AVD_VERSION@@|$AVD_VERSION|g" \
      -e "s|@@NODE_IMAGE@@|$NODE_IMAGE|g" \
      -e "s|@@ADMIN_HASH@@|${ADMIN_HASH:-}|g" > "$f"
  [ -n "${2:-}" ] && chmod "$2" "$f"
  echo "  write  $1"
}

# ---------------------------------------------------------------- prereqs ----
cmd_prereqs() {
  log "1/ Checking this machine"
  [ "$(id -u)" -ne 0 ] || die "Run as your normal user, not root. The script calls sudo itself."
  grep -q 'platform:el9' /etc/os-release 2>/dev/null || warn "This is not an EL9 system - the dnf steps may need changes."
  local mem cpus
  mem=$(awk '/MemTotal/ {printf "%d", $2/1048576}' /proc/meminfo); cpus=$(nproc)
  echo "  RAM ${mem} GB | CPUs ${cpus} | free disk on / $(df -h / | awk 'NR==2{print $4}')"
  [ "$mem" -ge 22 ] || warn "Only ${mem} GB RAM. 4x cEOS + GitLab + Nautobot wants about 24 GB. Add RAM in Proxmox, or run services after 'down'."
  [ "$cpus" -ge 4 ] || warn "Only ${cpus} vCPU. 6+ is better."
  sudo -v

  log "2/ Base packages"
  sudo dnf -y install dnf-plugins-core git curl wget tar xz vim tmux jq bind-utils net-tools openssl

  log "3/ Docker"
  if ! command -v docker >/dev/null 2>&1; then
    sudo dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
    sudo dnf -y install --allowerasing docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  fi
  # keep Docker's own networks out of 172.20.20.0/24 (containerlab management net)
  sudo systemctl enable docker
  if [ ! -f /etc/docker/daemon.json ]; then
    sudo mkdir -p /etc/docker
    sudo tee /etc/docker/daemon.json >/dev/null <<'EOF'
{ "default-address-pools": [ { "base": "10.200.0.0/16", "size": 24 } ] }
EOF
    sudo systemctl restart docker      # only on first run, so a running lab is never bounced
  else
    sudo systemctl start docker
  fi
  getent group docker | grep -qw "$USER" || sudo usermod -aG docker "$USER"

  log "4/ Kernel settings for cEOS"
  sudo tee /etc/sysctl.d/99-lab.conf >/dev/null <<'EOF'
fs.inotify.max_user_instances = 64000
fs.inotify.max_user_watches = 1048576
net.ipv4.ip_forward = 1
EOF
  sudo sysctl --system >/dev/null

  log "5/ containerlab"
  if ! command -v containerlab >/dev/null 2>&1; then
    sudo tee /etc/yum.repos.d/netdevops.repo >/dev/null <<'EOF'
[netdevops]
name=netdevops
baseurl=https://yum.fury.io/netdevops/
enabled=1
gpgcheck=0
EOF
    sudo dnf -y install containerlab || { warn "repo install failed, trying the upstream script"; curl -sL https://containerlab.dev/setup | sudo -E bash -s "all"; }
  fi
  getent group clab_admins >/dev/null && { getent group clab_admins | grep -qw "$USER" || sudo usermod -aG clab_admins "$USER"; }
  containerlab version | head -5

  if systemctl is-active --quiet firewalld; then
    log "6/ firewalld: opening Nautobot 8080, GitLab 8929 and 2224"
    for p in 8080 8929 2224; do sudo firewall-cmd --permanent --add-port=${p}/tcp >/dev/null; done
    sudo firewall-cmd --reload >/dev/null
  fi
  echo "  prereqs done"
}

# ------------------------------------------------------------------- ceos ----
cmd_ceos() {
  ensure_docker
  local tar="${CEOS_TAR:-}"
  [ -n "$tar" ] || tar=$(ls -t /tmp/cEOS64-lab-*.tar.xz 2>/dev/null | head -1 || true)
  [ -f "$tar" ] || die "No cEOS image found. Put cEOS64-lab-<version>.tar.xz in /tmp (or set CEOS_TAR=/path/file)."
  local tag; tag=$(basename "$tar"); tag=${tag#cEOS64-lab-}; tag=${tag%.tar.xz}
  log "Importing $tar as ceos:$tag"
  if docker image inspect "ceos:$tag" >/dev/null 2>&1; then
    echo "  ceos:$tag already imported"
  else
    docker import "$tar" "ceos:$tag"
  fi
  mkdir -p "$LAB_HOME"; echo "$tag" > "$LAB_HOME/.ceos_tag"
}

# ------------------------------------------------------------------ files ----
cmd_files() {
  init_env
  ceos_tag >/dev/null
  ADMIN_HASH=$(openssl passwd -6 admin)    # containerlab's default cEOS login is admin/admin (lab only)
  log "Writing lab files under $LAB_HOME  (FORCE=1 to overwrite existing)"

  # ---- containerlab topology ------------------------------------------------
  put clab/topology.clab.yml <<'EOF'
name: lab

mgmt:
  network: lab-mgmt
  ipv4-subnet: 172.20.20.0/24

topology:
  kinds:
    arista_ceos:
      image: ceos:@@CEOS_TAG@@
      env:
        CLAB_MGMT_VRF: MGMT
    linux:
      image: @@NODE_IMAGE@@

  nodes:
    spine1: {kind: arista_ceos, mgmt-ipv4: 172.20.20.11}
    spine2: {kind: arista_ceos, mgmt-ipv4: 172.20.20.12}
    leaf1:  {kind: arista_ceos, mgmt-ipv4: 172.20.20.21}
    leaf2:  {kind: arista_ceos, mgmt-ipv4: 172.20.20.22}

    host1:
      kind: linux
      mgmt-ipv4: 172.20.20.101
      exec:
        - ip addr add 10.10.10.11/24 dev eth1
        - ip route replace default via 10.10.10.1 dev eth1
    host2:
      kind: linux
      mgmt-ipv4: 172.20.20.102
      exec:
        - ip addr add 10.10.10.12/24 dev eth1
        - ip route replace default via 10.10.10.1 dev eth1

    fw1:
      kind: linux
      mgmt-ipv4: 172.20.20.31
      cap-add: [NET_ADMIN]
      binds:
        - fw1/nftables.conf:/etc/nftables.conf:ro
      exec:
        - sysctl -w net.ipv4.ip_forward=1
        - ip addr add 10.255.0.1/31 dev eth1
        - ip addr add 198.51.100.1/30 dev eth2
        - ip route add 10.10.0.0/16 via 10.255.0.0 dev eth1
        - nft -f /etc/nftables.conf

    fw2:
      kind: linux
      mgmt-ipv4: 172.20.20.33
      cap-add: [NET_ADMIN]
      binds:
        - fw1/nftables.conf:/etc/nftables.conf:ro
      exec:
        - sysctl -w net.ipv4.ip_forward=1
        - ip addr add 10.255.0.3/31 dev eth1
        - ip addr add 198.51.100.5/30 dev eth2
        - ip addr add 10.255.1.1/31 dev eth3
        - ip route add 10.10.0.0/16 via 10.255.0.2 dev eth1
        - ip route add 198.51.100.2/32 via 198.51.100.6 dev eth2
        - nft -f /etc/nftables.conf

    inet1:
      kind: linux
      mgmt-ipv4: 172.20.20.32
      exec:
        - ip addr add 198.51.100.2/30 dev eth1
        - ip route replace default via 198.51.100.1 dev eth1
        - sh -c 'mkdir -p /www && echo inet1-ok > /www/index.html'
        - httpd -p 80 -h /www
        - httpd -p 8080 -h /www

  links:
    - endpoints: ["leaf1:eth1", "spine1:eth1"]
    - endpoints: ["leaf1:eth2", "spine2:eth1"]
    - endpoints: ["leaf2:eth1", "spine1:eth2"]
    - endpoints: ["leaf2:eth2", "spine2:eth2"]
    - endpoints: ["host1:eth1", "leaf1:eth3"]
    - endpoints: ["host2:eth1", "leaf2:eth3"]
    - endpoints: ["fw1:eth1",   "leaf1:eth4"]
    - endpoints: ["fw1:eth2",   "inet1:eth1"]
    - endpoints: ["fw2:eth1", "leaf2:eth4"]
    - endpoints: ["fw2:eth2", "inet1:eth2"]
    - endpoints: ["fw1:eth3", "fw2:eth3"]
EOF

  put clab/fw1/nftables.conf <<'EOF'
# Core firewalls (fw1, fw2). inside = eth1 (fabric, VRF PROD), outside = eth2 (inet1)
flush ruleset

table inet corefw {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
    ip protocol icmp accept
    tcp dport 22 ip saddr 172.20.20.0/24 accept
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid drop
    ct state established,related counter accept

    # PROD (10.10.0.0/16) may go out: ping, web, DNS
    iifname "eth1" oifname "eth2" ip saddr 10.10.0.0/16 icmp type echo-request counter accept
    iifname "eth1" oifname "eth2" ip saddr 10.10.0.0/16 tcp dport { 80, 443 } counter accept
    iifname "eth1" oifname "eth2" ip saddr 10.10.0.0/16 udp dport 53 counter accept

    # nothing new from outside to inside, everything else is dropped and counted
    iifname "eth2" oifname "eth1" counter drop
    counter drop
  }
}
EOF

  # ---- images ----------------------------------------------------------------
  put docker/node/Dockerfile <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache nftables iproute2 iputils tcpdump curl bind-tools busybox-extras iperf3 openssh-client
CMD ["tail", "-f", "/dev/null"]
EOF

  put docker/avd/Dockerfile <<'EOF'
FROM python:3.12-slim
ARG UID=1000
ARG GID=1000
RUN apt-get update \
 && apt-get install -y --no-install-recommends git openssh-client curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "pyavd[ansible]==@@AVD_VERSION@@" "anta[cli]" yamllint
RUN ansible-galaxy collection install "arista.avd:==@@AVD_VERSION@@" -p /usr/share/ansible/collections
RUN groupadd -g ${GID} lab && useradd -m -u ${UID} -g ${GID} lab
WORKDIR /work
EOF

  # ---- AVD repo (this folder is what goes into GitLab) ------------------------
  put avd/ansible.cfg <<'EOF'
[defaults]
inventory = inventory/inventory.yml
host_key_checking = False
gathering = explicit
retry_files_enabled = False
jinja2_extensions = jinja2.ext.loopcontrols,jinja2.ext.do,jinja2.ext.i18n
deprecation_warnings = False
[persistent_connection]
command_timeout = 120
EOF

  put avd/.gitignore <<'EOF'
__pycache__/
.ansible/
EOF

  put avd/inventory/inventory.yml <<'EOF'
---
all:
  children:
    FABRIC:
      children:
        DC1:
          children:
            DC1_SPINES:
              hosts:
                spine1: {ansible_host: 172.20.20.11}
                spine2: {ansible_host: 172.20.20.12}
            DC1_LEAFS:
              hosts:
                leaf1: {ansible_host: 172.20.20.21}
                leaf2: {ansible_host: 172.20.20.22}
    NETWORK_SERVICES:
      children:
        DC1_LEAFS:
    CONNECTED_ENDPOINTS:
      children:
        DC1_LEAFS:
EOF

  put avd/inventory/group_vars/FABRIC.yml <<'EOF'
---
# Connection to the cEOS nodes (containerlab default login; lab only)
ansible_connection: ansible.netcommon.httpapi
ansible_network_os: arista.eos.eos
ansible_user: admin
ansible_password: admin
ansible_become: true
ansible_become_method: enable
ansible_httpapi_use_ssl: true
ansible_httpapi_validate_certs: false

fabric_name: FABRIC
underlay_routing_protocol: ebgp
overlay_routing_protocol: ebgp

mgmt_gateway: 172.20.20.1
mgmt_interface: Management0
mgmt_interface_vrf: MGMT

aaa_settings:
  local_users:
    - name: admin
      privilege: 15
      role: network-admin
      sha512_password: "@@ADMIN_HASH@@"

bgp_peer_groups:
  ipv4_underlay_peers:
    password: null
  evpn_overlay_peers:
    password: null
EOF

  put avd/inventory/group_vars/DC1_SPINES.yml <<'EOF'
---
type: spine
EOF

  put avd/inventory/group_vars/DC1_LEAFS.yml <<'EOF'
---
type: l3leaf
EOF

  put avd/inventory/group_vars/DC1.yml <<'EOF'
---
spine:
  defaults:
    platform: vEOS-lab
    bgp_as: 65001
    loopback_ipv4_pool: 10.250.1.0/24
  nodes:
    - name: spine1
      id: 1
      mgmt_ip: 172.20.20.11/24
    - name: spine2
      id: 2
      mgmt_ip: 172.20.20.12/24

l3leaf:
  defaults:
    platform: vEOS-lab
    loopback_ipv4_pool: 10.250.2.0/24
    vtep_loopback_ipv4_pool: 10.250.3.0/24
    uplink_interfaces: [Ethernet1, Ethernet2]
    uplink_switches: [spine1, spine2]
    uplink_ipv4_pool: 10.250.4.0/24
    virtual_router_mac_address: 00:1c:73:00:dc:01
  node_groups:
    - group: DC1_LEAF1
      bgp_as: 65101
      nodes:
        - name: leaf1
          id: 1
          mgmt_ip: 172.20.20.21/24
          uplink_switch_interfaces: [Ethernet1, Ethernet1]
    - group: DC1_LEAF2
      bgp_as: 65102
      nodes:
        - name: leaf2
          id: 2
          mgmt_ip: 172.20.20.22/24
          uplink_switch_interfaces: [Ethernet2, Ethernet2]
EOF

  put avd/inventory/group_vars/NETWORK_SERVICES.yml <<'EOF'
---
tenants:
  - name: LAB
    mac_vrf_vni_base: 10000
    vrfs:
      - name: PROD
        vrf_vni: 10
        svis:
          - id: 110
            name: PROD_V110
            enabled: true
            ip_address_virtual: 10.10.10.1/24
        # two active firewalls: fw1 on leaf1 Ethernet4, fw2 on leaf2 Ethernet4
        l3_interfaces:
          - interfaces: [Ethernet4]
            nodes: [leaf1]
            ip_addresses: [10.255.0.0/31]
            description: FW1_INSIDE
            enabled: true
          - interfaces: [Ethernet4]
            nodes: [leaf2]
            ip_addresses: [10.255.0.2/31]
            description: FW2_INSIDE
            enabled: true
        # default route to the own firewall, shared with every leaf through EVPN type-5.
        # A firewall that fails drops its link, the route goes away, and the other firewall takes over.
        static_routes:
          - prefix: 0.0.0.0/0
            next_hop: 10.255.0.1
            nodes: [leaf1]
          - prefix: 0.0.0.0/0
            next_hop: 10.255.0.3
            nodes: [leaf2]
EOF

  put avd/inventory/group_vars/CONNECTED_ENDPOINTS.yml <<'EOF'
---
servers:
  - name: host1
    adapters:
      - endpoint_ports: [eth1]
        switch_ports: [Ethernet3]
        switches: [leaf1]
        mode: access
        vlans: "110"
        spanning_tree_portfast: edge
  - name: host2
    adapters:
      - endpoint_ports: [eth1]
        switch_ports: [Ethernet3]
        switches: [leaf2]
        mode: access
        vlans: "110"
        spanning_tree_portfast: edge
EOF

  put avd/playbooks/build.yml <<'EOF'
---
- name: Build configs and documentation
  hosts: FABRIC
  gather_facts: false
  tasks:
    - name: Generate structured configs
      ansible.builtin.import_role:
        name: arista.avd.eos_designs
    - name: Generate device configs
      ansible.builtin.import_role:
        name: arista.avd.eos_cli_config_gen
EOF

  put avd/playbooks/deploy.yml <<'EOF'
---
- name: Deploy configs to the switches over eAPI
  hosts: FABRIC
  gather_facts: false
  tasks:
    - name: Push intended configs
      ansible.builtin.import_role:
        name: arista.avd.eos_config_deploy_eapi
EOF

  put avd/anta/inventory.yml <<'EOF'
---
anta_inventory:
  hosts:
    - {host: 172.20.20.11, name: spine1, tags: [spine]}
    - {host: 172.20.20.12, name: spine2, tags: [spine]}
    - {host: 172.20.20.21, name: leaf1, tags: [leaf]}
    - {host: 172.20.20.22, name: leaf2, tags: [leaf]}
EOF

  put avd/anta/catalog.yml <<'EOF'
---
anta.tests.system:
  - VerifyUptime:
      minimum: 60

anta.tests.vxlan:
  - VerifyVxlan1Interface:
      filters:
        tags: [leaf]

anta.tests.interfaces:
  - VerifyInterfacesStatus:
      interfaces:
        - name: Ethernet1
          status: up

anta.tests.routing.bgp:
  - VerifyBGPPeersHealth:
      address_families:
        - afi: ipv4
          safi: unicast
  - VerifyBGPPeersHealth:
      address_families:
        - afi: evpn
EOF

  put avd/.gitlab-ci.yml <<'EOF'
stages: [lint, build, precheck, deploy, postcheck]

default:
  image: lab-avd:@@AVD_VERSION@@

variables:
  ANSIBLE_FORCE_COLOR: "1"
  ANTA_USERNAME: admin      # lab default; move to masked CI/CD variables for anything real
  ANTA_PASSWORD: admin

lint:
  stage: lint
  script:
    - yamllint -d relaxed inventory/inventory.yml inventory/group_vars playbooks anta
    - anta check catalog --catalog anta/catalog.yml

build:
  stage: build
  script:
    - ansible-playbook playbooks/build.yml
  artifacts:
    paths:
      - inventory/intended/configs
      - inventory/documentation
    expire_in: 1 week

precheck:
  stage: precheck
  script:
    - ansible-playbook playbooks/deploy.yml --check --diff

deploy:
  stage: deploy
  when: manual
  script:
    - ansible-playbook playbooks/deploy.yml

postcheck:
  stage: postcheck
  needs: [deploy]
  script:
    - anta nrfu --inventory anta/inventory.yml --catalog anta/catalog.yml table
EOF

  # ---- Nautobot ---------------------------------------------------------------
  put nautobot/docker-compose.yml <<'EOF'
x-nautobot-env: &nautobot-env
  NAUTOBOT_ALLOWED_HOSTS: "*"
  NAUTOBOT_SECRET_KEY: ${NAUTOBOT_SECRET_KEY}
  NAUTOBOT_DB_ENGINE: django.db.backends.postgresql
  NAUTOBOT_DB_HOST: db
  NAUTOBOT_DB_PORT: "5432"
  NAUTOBOT_DB_NAME: nautobot
  NAUTOBOT_DB_USER: nautobot
  NAUTOBOT_DB_PASSWORD: ${NAUTOBOT_DB_PASSWORD}
  NAUTOBOT_REDIS_HOST: redis
  NAUTOBOT_REDIS_PORT: "6379"
  NAUTOBOT_REDIS_PASSWORD: ${NAUTOBOT_REDIS_PASSWORD}

services:
  db:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: nautobot
      POSTGRES_PASSWORD: ${NAUTOBOT_DB_PASSWORD}
      POSTGRES_DB: nautobot
    volumes:
      - ./data/postgres:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U nautobot -d nautobot"]
      interval: 5s
      retries: 20

  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: ["sh", "-c", "exec redis-server --requirepass \"$$NAUTOBOT_REDIS_PASSWORD\""]
    environment:
      NAUTOBOT_REDIS_PASSWORD: ${NAUTOBOT_REDIS_PASSWORD}

  nautobot:
    image: ${NAUTOBOT_IMAGE}
    restart: unless-stopped
    depends_on:
      db: {condition: service_healthy}
      redis: {condition: service_started}
    ports:
      - "8080:8080"
    environment:
      <<: *nautobot-env
      NAUTOBOT_CREATE_SUPERUSER: "true"
      NAUTOBOT_SUPERUSER_NAME: admin
      NAUTOBOT_SUPERUSER_EMAIL: admin@lab.local
      NAUTOBOT_SUPERUSER_PASSWORD: ${NAUTOBOT_ADMIN_PASSWORD}
      NAUTOBOT_SUPERUSER_API_TOKEN: ${NAUTOBOT_API_TOKEN}

  worker:
    image: ${NAUTOBOT_IMAGE}
    restart: unless-stopped
    depends_on: [nautobot]
    command: ["nautobot-server", "celery", "worker"]
    environment:
      <<: *nautobot-env
      NAUTOBOT_DOCKER_SKIP_INIT: "true"

  scheduler:
    image: ${NAUTOBOT_IMAGE}
    restart: unless-stopped
    depends_on: [nautobot]
    command: ["nautobot-server", "celery", "beat"]
    environment:
      <<: *nautobot-env
      NAUTOBOT_DOCKER_SKIP_INIT: "true"
EOF

  # ---- GitLab + runner ----------------------------------------------------------
  put gitlab/docker-compose.yml <<'EOF'
services:
  gitlab:
    image: ${GITLAB_IMAGE}
    container_name: gitlab
    hostname: gitlab.lab
    restart: unless-stopped
    shm_size: 256m
    ports:
      - "8929:8929"
      - "2224:22"
    environment:
      GITLAB_OMNIBUS_CONFIG: |
        external_url 'http://${LAB_IP}:8929'
        gitlab_rails['gitlab_shell_ssh_port'] = 2224
        gitlab_rails['initial_root_password'] = '${GITLAB_ROOT_PASSWORD}'
        puma['worker_processes'] = 0
        sidekiq['concurrency'] = 5
        prometheus_monitoring['enable'] = false
    volumes:
      - ./config:/etc/gitlab
      - ./logs:/var/log/gitlab
      - ./data:/var/opt/gitlab
EOF

  put runner/docker-compose.yml <<'EOF'
services:
  runner:
    image: ${RUNNER_IMAGE}
    container_name: gitlab-runner
    restart: unless-stopped
    volumes:
      - ./config:/etc/gitlab-runner
      - /var/run/docker.sock:/var/run/docker.sock
EOF

  echo; echo "  files done"
}

# ----------------------------------------------------------------- images ----
cmd_images() {
  ensure_docker; init_env
  log "Building images (first time takes a few minutes)"
  docker build -t "$NODE_IMAGE" "$LAB_HOME/docker/node"
  docker build -t "lab-avd:$AVD_VERSION" \
    --build-arg UID="$(id -u)" --build-arg GID="$(id -g)" "$LAB_HOME/docker/avd"
}

# ---------------------------------------------------------------- topology ---
wait_eapi() {
  log "Waiting for cEOS eAPI (usually 1-3 minutes after deploy)"
  local ip n
  for ip in $MGMT_IPS; do
    n=0
    until timeout 2 bash -c "</dev/tcp/$ip/443" 2>/dev/null; do
      n=$((n+1)); [ "$n" -le 60 ] || die "$ip: eAPI not answering after 5 minutes. Check: docker logs clab-lab-<node>"
      sleep 5
    done
    echo "  $ip eAPI up"
  done
}

cmd_up() {
  ensure_docker
  [ -f "$TOPO" ] || die "No topology yet. Run: $0 files"
  docker image inspect "$NODE_IMAGE" >/dev/null 2>&1 || cmd_images
  log "Deploying the containerlab topology"
  sudo containerlab deploy -t "$TOPO"
  if [ -x "$LAB_HOME/aquafw.sh" ]; then "$LAB_HOME/aquafw.sh" fw-paths || warn "The return paths for two firewalls are not set. Run: ./aquafw.sh fw-paths"; fi
  wait_eapi
}

cmd_down() { log "Destroying the lab"; sudo containerlab destroy -t "$TOPO" --cleanup; }

# -------------------------------------------------------------------- AVD ----
avd_run() {
  docker run --rm --network host --user "$(id -u):$(id -g)" \
    -e ANSIBLE_HOME=/tmp/.ansible -e ANSIBLE_FORCE_COLOR=1 \
    -v "$LAB_HOME/avd:/work" -w /work "lab-avd:$AVD_VERSION" "$@"
}
cmd_build()  { ensure_docker; log "AVD build";                avd_run ansible-playbook playbooks/build.yml; }
cmd_diff()   { ensure_docker; log "AVD deploy dry run (diff)"; avd_run ansible-playbook playbooks/deploy.yml --check --diff; }
cmd_deploy() { ensure_docker; wait_eapi; log "AVD deploy to the switches"; avd_run ansible-playbook playbooks/deploy.yml; }
cmd_anta()   { ensure_docker; log "ANTA checks"
  avd_run anta nrfu --inventory anta/inventory.yml --catalog anta/catalog.yml -u admin -p admin table; }

# ------------------------------------------------------------------- tests ---
cmd_test() {
  ensure_docker
  local ok=0 bad=0
  t() { # t <expect pass|block> <description> <node> <command...>
    local expect="$1" desc="$2" node="$3"; shift 3
    if docker exec "clab-lab-$node" "$@" >/dev/null 2>&1; then r=pass; else r=block; fi
    if [ "$r" = "$expect" ]; then printf '  \033[32mOK  \033[0m %s\n' "$desc"; ok=$((ok+1))
    else printf '  \033[31mFAIL\033[0m %s (expected %s, got %s)\n' "$desc" "$expect" "$r"; bad=$((bad+1)); fi
  }
  log "Data-path and firewall tests"
  t pass  "host1 -> anycast gateway 10.10.10.1"      host1 ping -c2 -W2 10.10.10.1
  t pass  "host1 -> host2 across VXLAN (L2 stretch)" host1 ping -c2 -W2 10.10.10.12
  t pass  "host1 -> inet1 ping through the firewall"          host1 ping -c2 -W2 198.51.100.2
  t pass  "host2 -> inet1 web :80 through the firewall"       host2 curl -sf -m4 http://198.51.100.2/
  t block "host1 -> inet1 :8080 must be blocked"     host1 curl -sf -m4 http://198.51.100.2:8080/
  t block "inet1 -> host1 (outside to inside) blocked" inet1 ping -c2 -W2 10.10.10.11
  local tbl f   # AQUA-FW replaces the static corefw table with its own
  for f in fw1 fw2; do
    docker ps --format '{{.Names}}' | grep -qx "clab-lab-$f" || continue
    tbl=corefw; if docker exec "clab-lab-$f" nft list table inet aqua >/dev/null 2>&1; then tbl=aqua; fi
    echo; echo "$f forward counters (table $tbl):"
    docker exec "clab-lab-$f" nft list chain inet "$tbl" forward | sed 's/^/    /'
  done
  echo; echo "passed $ok, failed $bad"
  [ "$bad" -eq 0 ]
}

# ---------------------------------------------------------------- Nautobot ---
cmd_nautobot() {
  ensure_docker; init_env
  log "Starting Nautobot (first start runs migrations, allow 3-5 minutes)"
  NAUTOBOT_IMAGE="$NAUTOBOT_IMAGE" docker compose --env-file "$ENV_FILE" \
    -f "$LAB_HOME/nautobot/docker-compose.yml" up -d
  echo "  Nautobot: http://$(my_ip):8080   user: admin   password/token: see $ENV_FILE"
}

# ------------------------------------------------------------------ GitLab ---
wait_gitlab() {
  log "Waiting for GitLab (first start takes 5-10 minutes)"
  local i st
  for i in $(seq 1 120); do
    st=$(docker inspect -f '{{.State.Health.Status}}' gitlab 2>/dev/null || echo none)
    [ "$st" = healthy ] && { echo "  GitLab is healthy"; return 0; }
    sleep 10
  done
  die "GitLab not healthy after 20 minutes. Check: docker logs gitlab | tail"
}

gl_login() {
  GL_TOKEN=$(curl -fsS --max-time 30 -X POST "$GL_URL/oauth/token" \
    --data-urlencode grant_type=password --data-urlencode username=root \
    --data-urlencode "password=$GITLAB_ROOT_PASSWORD" | jq -r .access_token 2>/dev/null) || return 1
  [ -n "$GL_TOKEN" ] && [ "$GL_TOKEN" != null ]
}
gl_api() { curl -fsS --max-time 60 -H "Authorization: Bearer $GL_TOKEN" "$@"; }

cmd_gitlab() {
  ensure_docker; init_env
  log "Starting GitLab CE"
  LAB_IP="$(my_ip)" GITLAB_IMAGE="$GITLAB_IMAGE" docker compose --env-file "$ENV_FILE" \
    -f "$LAB_HOME/gitlab/docker-compose.yml" up -d
  wait_gitlab
  echo "  GitLab: http://$(my_ip):8929   user: root   password: see $ENV_FILE"

  if gl_login; then
    log "Creating GitLab user '$LAB_USER'"
    gl_api -X POST "$GL_URL/api/v4/users" \
      --data-urlencode "email=$LAB_USER@lab.local" --data-urlencode "username=$LAB_USER" \
      --data-urlencode "name=$LAB_USER" --data-urlencode "password=$GITLAB_USER_PASSWORD" \
      --data skip_confirmation=true >/dev/null || warn "user create failed (it may already exist)"
  else
    warn "API login as root failed - do the account steps in the web UI (see the runbook)."
  fi
}

cmd_runner() {
  ensure_docker; init_env
  local rt="${1:-}"
  if grep -q 'glrt-' "$LAB_HOME/runner/config/config.toml" 2>/dev/null && [ "${FORCE:-0}" != 1 ]; then
    echo "  runner already registered (FORCE=1 to redo)"; return 0
  fi
  if [ -z "$rt" ]; then
    log "Creating an instance runner through the GitLab API"
    if gl_login; then
      rt=$(gl_api -X POST "$GL_URL/api/v4/user/runners" --data runner_type=instance_type \
            --data description=lab-runner --data run_untagged=true --data locked=false | jq -r .token 2>/dev/null) || rt=""
    fi
    if [[ "$rt" != glrt-* ]]; then
      warn "Could not create the runner automatically. Do this once in the GitLab web UI:"
      echo "   Admin area > CI/CD > Runners > New instance runner > tick 'Run untagged jobs' > Create"
      echo "   then run:  $0 runner glrt-XXXXXXXX   (the token it shows)"
      return 1
    fi
  fi
  log "Registering the runner (docker executor, host network so jobs can reach the switches)"
  RUNNER_IMAGE="$RUNNER_IMAGE" docker compose -f "$LAB_HOME/runner/docker-compose.yml" up -d
  sleep 3
  docker exec gitlab-runner gitlab-runner register --non-interactive \
    --url "http://$(my_ip):8929" --token "$rt" --executor docker \
    --docker-image "lab-avd:$AVD_VERSION" --docker-pull-policy if-not-present \
    --docker-network-mode host --description lab-runner
  docker exec gitlab-runner gitlab-runner verify || true
}

cmd_push() {
  ensure_docker; init_env
  gl_login || die "Cannot log in to the GitLab API. Create project '$PROJECT_NAME' in the web UI and push by hand."
  log "Creating project root/$PROJECT_NAME and pushing the AVD repo"
  gl_api -X POST "$GL_URL/api/v4/projects" --data name="$PROJECT_NAME" --data visibility=private \
     >/dev/null 2>&1 || echo "  (project already exists)"
  local pid uid
  pid=$(gl_api "$GL_URL/api/v4/projects/root%2F$PROJECT_NAME" | jq -r .id)
  uid=$(gl_api "$GL_URL/api/v4/users?username=$LAB_USER" | jq -r '.[0].id // empty')
  [ -n "$uid" ] && gl_api -X POST "$GL_URL/api/v4/projects/$pid/members" \
     --data user_id="$uid" --data access_level=40 >/dev/null 2>&1 || true

  cd "$LAB_HOME/avd"
  [ -d .git ] || git init -q -b main
  git add -A
  git -c user.name=lab -c user.email=lab@lab.local commit -q -m "AVD lab: fabric, firewall link, ANTA, CI" 2>/dev/null || echo "  (nothing new to commit)"
  git remote remove origin 2>/dev/null || true
  git remote add origin "http://$(my_ip):8929/root/$PROJECT_NAME.git"
  git push -q "http://oauth2:${GL_TOKEN}@127.0.0.1:8929/root/$PROJECT_NAME.git" HEAD:main
  echo "  pushed. Pipeline: http://$(my_ip):8929/root/$PROJECT_NAME/-/pipelines"
}

# ----------------------------------------------------------------- misc ------
cmd_status() {
  ensure_docker; init_env
  echo "VM IP:     $(my_ip)"
  echo "Nautobot:  http://$(my_ip):8080   (admin)"
  echo "GitLab:    http://$(my_ip):8929   (root, and $LAB_USER)"
  echo "Secrets:   cat $ENV_FILE"
  echo; docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' | sed -n '1,40p'
}
cmd_stop() {
  ensure_docker; init_env
  log "Stopping Nautobot, GitLab and the runner (data is kept)"
  docker compose --env-file "$ENV_FILE" -f "$LAB_HOME/nautobot/docker-compose.yml" down || true
  LAB_IP="$(my_ip)" docker compose --env-file "$ENV_FILE" -f "$LAB_HOME/gitlab/docker-compose.yml" down || true
  docker compose -f "$LAB_HOME/runner/docker-compose.yml" down || true
}
cmd_secrets() { init_env; echo "Passwords and tokens are in $ENV_FILE (mode 600). Show them with:  cat $ENV_FILE"; }

cmd_all() {
  # keep sudo alive for the long run
  sudo -v
  ( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) 2>/dev/null &
  cmd_prereqs
  ensure_docker
  cmd_ceos
  cmd_files
  cmd_images
  cmd_up
  cmd_build
  cmd_deploy
  cmd_anta || warn "ANTA reported failures - BGP may still be converging; rerun: $0 anta"
  cmd_test  || warn "Some data-path tests failed - see the output above and the runbook troubleshooting."
  cmd_nautobot
  cmd_gitlab
  cmd_runner || true
  cmd_push   || warn "Push skipped - see the message above."
  echo; cmd_status
}

cmd_help() {
  cat <<EOF
Usage: $0 <step>

  all        everything below, in order (about 30-45 minutes)
  prereqs    Docker, containerlab, kernel settings, firewall ports
  ceos       import the cEOS tarball from /tmp into Docker
  files      write the topology, firewall rules, AVD repo, compose files
  images     build lab-node and lab-avd images
  up         deploy the containerlab topology (9 nodes)
  build      AVD: generate configs and docs
  diff       AVD: show what deploy would change (dry run)
  deploy     AVD: push configs to the switches over eAPI
  anta       ANTA post-checks
  test       ping / VXLAN / firewall tests
  nautobot   start Nautobot
  gitlab     start GitLab and create your account
  runner     register the runner (auto, or: runner glrt-TOKEN)
  push       create project and push the AVD repo (starts the pipeline)
  status     URLs and running containers
  secrets    where the generated passwords are
  stop       stop Nautobot, GitLab, runner (keeps data)
  down       destroy the containerlab topology

Env overrides: LAB_HOME, CEOS_TAR, AVD_VERSION, NAUTOBOT_IMAGE, GITLAB_IMAGE, LAB_USER, FORCE=1
EOF
}

case "${1:-help}" in
  all) cmd_all ;;        prereqs) cmd_prereqs ;;  ceos) cmd_ceos ;;
  files) cmd_files ;;    images) cmd_images ;;    up) cmd_up ;;
  down) cmd_down ;;      build) cmd_build ;;      diff) cmd_diff ;;
  deploy) cmd_deploy ;;  anta) cmd_anta ;;        test) cmd_test ;;
  nautobot) cmd_nautobot ;; gitlab) cmd_gitlab ;; runner) shift; cmd_runner "${1:-}" ;;
  push) cmd_push ;;      status) cmd_status ;;    secrets) cmd_secrets ;;
  stop) cmd_stop ;;      help|-h|--help) cmd_help ;;
  *) cmd_help; exit 1 ;;
esac
