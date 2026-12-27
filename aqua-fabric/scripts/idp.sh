#!/usr/bin/env bash
# idp.sh - identity for the lab: a real Active Directory (Samba AD DC) and FreeRADIUS, both in containers.
# Every account is  labuser / change-me-lab.  FreeRADIUS checks the password against AD, and answers with a
# Security Group Tag (Cisco-AVPair cts:security-group-tag) chosen by the host address that is asking.
#
#   ./idp.sh up        build the image, start AD and RADIUS, wait until they answer, run the test
#   ./idp.sh test      ask RADIUS about host1, host2 and an unknown host
#   ./idp.sh status | users | logs | down | reset (reset also wipes the AD data)
#
# AD 172.20.20.51 (lab.local)   RADIUS 172.20.20.52 :1812  shared secret change-me-radius   on the lab management network.
# Tag per host lives in ~/lab/idp/sgt-map  (ip=tag,ip=tag). Change it, then ./idp.sh restart-radius. The dashboard does this for you.
# Lab only: the password is the user name, and simple LDAP binds are allowed on purpose.
set -Eeuo pipefail

SELF="$(readlink -f "${BASH_SOURCE[0]}")"; ORIG_ARGS=("$@")
LAB_HOME="${LAB_HOME:-$HOME/lab}"
I="$LAB_HOME/idp"
IMG=lab-idp:1.1
NET=lab-mgmt
AD_IP=172.20.20.51; RAD_IP=172.20.20.52
SECRET=change-me-radius
say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m  %s\n' "$*" >&2; }
die() { printf '\033[1;31mxx\033[0m  %s\n' "$*" >&2; exit 1; }
[[ $EUID -ne 0 ]] || die "Run this as your normal lab user (labuser), not root."

ensure_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is not installed."
  docker info >/dev/null 2>&1 && return 0
  if [ -z "${LAB_REEXEC:-}" ] && getent group docker | grep -qw "$USER"; then
    export LAB_REEXEC=1
    exec sg docker -c "$(printf '%q ' "$SELF" "${ORIG_ARGS[@]}")"
  fi
  die "Cannot talk to Docker."
}

write_assets() {
  mkdir -p "$I/build"
  cat > "$I/build/Dockerfile" <<'EOF'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision winbind ldb-tools ldap-utils krb5-user \
      freeradius freeradius-ldap freeradius-utils iproute2 iputils-ping ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY radius_setup.sh ad-entry.sh radius-entry.sh /opt/
RUN chmod +x /opt/*.sh
EOF
  cat > "$I/build/radius_setup.sh" <<'SHEOF'
#!/bin/sh
# Turns a stock FreeRADIUS 3 config into the lab one. Usage: radius_setup.sh <raddb dir>
# Reads: AD_HOST AD_BIND_DN AD_BIND_PW RADIUS_SECRET SGT_MAP ("ip=tag,ip=tag", tag is a decimal SGT)
set -eu
R="${1:?raddb dir}"
cd "$R"
rm -f mods-enabled/* sites-enabled/*
for m in always attr_filter preprocess pap expr; do ln -s "../mods-available/$m" "mods-enabled/$m"; done

cat > mods-available/ldap <<'EOF'
ldap {
	server = "$ENV{AD_HOST}"
	port = 389
	identity = "$ENV{AD_BIND_DN}"
	password = "$ENV{AD_BIND_PW}"
	base_dn = "DC=lab,DC=local"
	user {
		base_dn = "${..base_dn}"
		filter = "(sAMAccountName=%{%{Stripped-User-Name}:-%{User-Name}})"
	}
	options {
		chase_referrals = no
		rebind = no
		res_timeout = 10
		srv_timelimit = 3
		net_timeout = 2
		idle = 60
		probes = 3
		interval = 3
	}
	pool {
		start = 1
		min = 1
		max = 4
		spare = 1
		uses = 0
		retry_delay = 2
		lifetime = 0
		idle_timeout = 60
	}
}
EOF
ln -s ../mods-available/ldap mods-enabled/ldap

cat > clients.conf <<EOF
client lab {
	ipaddr = 0.0.0.0/0
	secret = ${RADIUS_SECRET}
	shortname = lab
	nas_type = other
	require_message_authenticator = no
	limit_proxy_state = no
}
client localhost {
	ipaddr = 127.0.0.1
	secret = ${RADIUS_SECRET}
	shortname = localhost
	require_message_authenticator = no
	limit_proxy_state = no
}
EOF

# host address -> SGT. The tag goes back as a Cisco TrustSec attribute: cts:security-group-tag=<4 hex digits>-<version>
{
  echo "# generated from SGT_MAP, do not edit by hand"
  echo "sgt_by_host {"
  first=1
  OLDIFS=$IFS; IFS=,
  for pair in $SGT_MAP; do
    ip=${pair%%=*}; tag=${pair##*=}
    hex=$(printf '%04x' "$tag")
    if [ $first = 1 ]; then kw=if; first=0; else kw=elsif; fi
    echo "	$kw (&Calling-Station-Id == \"$ip\") {"
    echo "		update reply {"
    echo "			Cisco-AVPair := \"cts:security-group-tag=${hex}-00\""
    echo "		}"
    echo "	}"
  done
  IFS=$OLDIFS
  echo "}"
} > policy.d/sgt_by_host

cat > sites-available/lab <<'EOF'
server default {
	listen {
		type = auth
		ipaddr = *
		port = 1812
	}
	authorize {
		filter_username
		preprocess
		ldap
		if ((ok || updated) && &User-Password) {
			update control {
				&Auth-Type := ldap
			}
		}
		pap
	}
	authenticate {
		Auth-Type ldap {
			ldap
		}
		Auth-Type PAP {
			pap
		}
	}
	post-auth {
		sgt_by_host
		Post-Auth-Type REJECT {
			attr_filter.access_reject
		}
	}
}
EOF
ln -s ../sites-available/lab sites-enabled/lab
SHEOF
  cat > "$I/build/ad-entry.sh" <<'SHEOF'
#!/bin/bash
set -e
: "${ADMIN_PASS:?}"
if [ ! -f /var/lib/samba/.lab-ready ]; then
  echo "first start: creating the lab.local domain (about 30 seconds)"
  rm -f /etc/samba/smb.conf
  rm -rf /var/lib/samba/private /var/lib/samba/sysvol    # clears a half-finished earlier try
  samba-tool domain provision --use-rfc2307 --realm=LAB.LOCAL --domain=LAB --server-role=dc \
      --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASS" --option="dns forwarder=${DNS_FWD:-1.1.1.1}" \
      --option="posix:eadb=/var/lib/samba/private/eadb.tdb"
  sed -i '/^\[global\]/a\	ldap server require strong auth = no' /etc/samba/smb.conf
  samba-tool domain passwordsettings set --complexity=off --min-pwd-length=1 --min-pwd-age=0 --history-length=0 --max-pwd-age=0
  samba-tool user create labuser change-me-lab
  samba-tool group add lab-prod
  samba-tool group addmembers lab-prod labuser
  touch /var/lib/samba/.lab-ready
  echo "domain ready: labuser / change-me-lab"
fi
exec samba -i
SHEOF
  cat > "$I/build/radius-entry.sh" <<'SHEOF'
#!/bin/bash
set -e
R=/etc/freeradius/3.0
echo "waiting for AD at $AD_HOST"
for i in $(seq 120); do
  ldapsearch -x -H "ldap://$AD_HOST" -D "$AD_BIND_DN" -w "$AD_BIND_PW" -b "DC=lab,DC=local" -s base >/dev/null 2>&1 && break
  sleep 2
done
export SGT_MAP="$(cat /idp/sgt-map 2>/dev/null || echo "$SGT_MAP_DEFAULT")"
echo "tag per host: $SGT_MAP"
/opt/radius_setup.sh "$R"
chown -R freerad:freerad "$R"
exec freeradius -f -l stdout -d "$R" ${RADIUS_DEBUG:+-X}
SHEOF
  [[ -f "$I/sgt-map" ]] || echo "10.10.10.11=10,10.10.10.12=20" > "$I/sgt-map"
  [[ -f "$I/.admin" ]] || { umask 077; head -c 18 /dev/urandom | base64 | tr -d '/+=' | sed 's/$/-Aa1!/' > "$I/.admin"; }
}

running() { [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" == true ]]; }

radius_ask() {  # ip -> prints "accepted TAG" or "rejected"
  docker exec lab-radius sh -c "printf 'User-Name=labuser,User-Password=change-me-lab,Calling-Station-Id=$1\n' | radclient -x 127.0.0.1:1812 auth $SECRET" 2>&1
}

do_test() {
  ensure_docker
  running lab-radius || die "RADIUS is not running. ./idp.sh up"
  local ok=1 out ip
  printf '  %-14s %s\n' "host" "RADIUS says"
  for ip in $(tr ',' '\n' < "$I/sgt-map" | cut -d= -f1) 10.10.10.99; do
    out=$(radius_ask "$ip" || true)
    if grep -q "Access-Accept" <<<"$out"; then
      tag=$(grep -o 'security-group-tag=[0-9a-f]*' <<<"$out" | cut -d= -f2 || true)
      if [[ -n "$tag" ]]; then printf '  %-14s accepted, tag %d\n' "$ip" "$((16#${tag}))"
      else printf '  %-14s accepted, NO tag (the firewall will drop this host)\n' "$ip"; fi
    else printf '  %-14s rejected\n' "$ip"; ok=0; fi
  done
  out=$(docker exec lab-radius sh -c "printf 'User-Name=labuser,User-Password=wrong,Calling-Station-Id=10.10.10.11\n' | radclient -x 127.0.0.1:1812 auth $SECRET" 2>&1 || true)
  grep -q "Access-Reject" <<<"$out" && echo "  wrong password rejected by AD: yes" || { echo "  wrong password was NOT rejected"; ok=0; }
  (( ok )) && say "Identity test passed" || { warn "Identity test failed, see ./idp.sh logs"; return 1; }
}

do_up() {
  ensure_docker; write_assets
  docker network inspect "$NET" >/dev/null 2>&1 || die "Network $NET not found. Start the lab first (./lab.sh up)."
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    say "Building the identity image (Samba AD and FreeRADIUS, needs internet, a few minutes)"
    docker build -q -t "$IMG" "$I/build" >/dev/null
  fi
  for c in lab-ad lab-radius; do   # a container built from an older image is replaced
    [[ "$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null || true)" == "$IMG" ]] || docker rm -f "$c" >/dev/null 2>&1 || true
  done
  local admin; admin=$(cat "$I/.admin")
  if ! running lab-ad; then
    docker rm -f lab-ad >/dev/null 2>&1 || true
    say "Starting Active Directory (lab.local) at $AD_IP"
    docker run -d --name lab-ad --hostname lab-ad --network "$NET" --ip "$AD_IP" --restart unless-stopped \
      -v lab-ad-etc:/etc/samba -v lab-ad-data:/var/lib/samba -e ADMIN_PASS="$admin" \
      --entrypoint /opt/ad-entry.sh "$IMG" >/dev/null
  fi
  if ! running lab-radius; then
    docker rm -f lab-radius >/dev/null 2>&1 || true
    say "Starting FreeRADIUS at $RAD_IP (waits for AD)"
    docker run -d --name lab-radius --hostname lab-radius --network "$NET" --ip "$RAD_IP" --restart unless-stopped \
      -v "$I/sgt-map:/idp/sgt-map:ro" \
      -e AD_HOST="$AD_IP" -e AD_BIND_DN="labuser@lab.local" -e AD_BIND_PW=change-me-lab -e RADIUS_SECRET="$SECRET" \
      -e SGT_MAP_DEFAULT="10.10.10.11=10,10.10.10.12=20" \
      --entrypoint /opt/radius-entry.sh "$IMG" >/dev/null
  fi
  say "Waiting for the domain and RADIUS (first start takes about a minute)"
  local n=0
  until docker exec lab-radius sh -c "printf 'User-Name=labuser,User-Password=change-me-lab,Calling-Station-Id=10.10.10.11\n' | radclient 127.0.0.1:1812 auth $SECRET" 2>/dev/null | grep -q Access-Accept; do
    n=$((n+1)); (( n < 90 )) || { warn "Not answering after 3 minutes. ./idp.sh logs"; return 1; }
    sleep 2
  done
  touch "$I/enabled"
  do_test
}

do_down() { ensure_docker; docker rm -f lab-radius lab-ad >/dev/null 2>&1 || true; rm -f "$I/enabled"; say "AD and RADIUS stopped (AD data is kept, ./idp.sh reset wipes it)"; }
do_reset() { do_down; docker volume rm lab-ad-etc lab-ad-data >/dev/null 2>&1 || true; say "AD data wiped. Next ./idp.sh up creates a fresh domain."; }

do_status() {
  ensure_docker
  for c in lab-ad lab-radius; do running "$c" && printf '  %-12s running\n' "$c" || printf '  %-12s not running\n' "$c"; done
  [[ -f "$I/sgt-map" ]] && echo "  tag per host: $(cat "$I/sgt-map")"
}

cmd="${1:-help}"; shift || true
mkdir -p "$I"
case "$cmd" in
  up) do_up;;  down) do_down;;  reset) do_reset;;  test) do_test;;  status) do_status;;
  restart-radius) ensure_docker; docker restart lab-radius >/dev/null; say "RADIUS restarted with the new tag map";;
  users) ensure_docker; docker exec lab-ad samba-tool user list;;
  logs) ensure_docker; for c in lab-ad lab-radius; do echo "--- $c"; docker logs --tail=25 "$c" 2>&1; done;;
  *) sed -n '2,12p' "$SELF" | sed 's/^# \{0,1\}//';;
esac
