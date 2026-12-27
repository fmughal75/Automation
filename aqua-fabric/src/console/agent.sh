#!/bin/sh
# wlc-agent - runs on an OpenWrt access point and talks to the lab wireless controller.
#
#   sh agent.sh install http://<controller>:8090 <key>    set this device up as an access point and start the agent
#   wlc-agent status                                      what it is doing
#   wlc-agent once                                        one check-in now
#   wlc-agent uninstall
#
# It checks in every 30 seconds. The controller sends the networks (SSIDs), roaming and radio settings,
# the agent applies them with uci. Written for busybox ash, uses only what OpenWrt ships with
# (apart from wpad-mbedtls, which the install step adds for WPA3 and fast roaming).

CONF=/etc/wlc.conf
STATE=/etc/wlc.state
BIN=/usr/sbin/wlc-agent
log() { logger -t wlc "$*" 2>/dev/null; echo "wlc: $*"; }

load() { [ -f "$CONF" ] && . "$CONF"; : "${CONTROLLER:?not installed}"; : "${KEY:?not installed}"; }

mac_of() {
  for i in br-lan eth0 lan; do [ -r /sys/class/net/$i/address ] && { cat /sys/class/net/$i/address; return; }; done
}

sha() { sha256sum | cut -d' ' -f1; }

fetch() { # url outfile [postfile]
  local f=wget
  command -v uclient-fetch >/dev/null 2>&1 && f=uclient-fetch
  if [ -n "$3" ]; then $f -q -T 10 -O "$2" --post-file="$3" "$1" 2>/dev/null
  else $f -q -T 10 -O "$2" "$1" 2>/dev/null; fi
}

signed_url() { # path bodyfile
  local ts inner sig mac="$MAC"
  ts=$(date +%s)
  inner=$({ printf '%s' "$KEY"; printf '%s\n%s\n' "$ts" "$mac"; [ -s "$2" ] && cat "$2"; } | sha)
  sig=$(printf '%s%s' "$KEY" "$inner" | sha)
  echo "$CONTROLLER$1?mac=$mac&ts=$ts&sig=$sig"
}

band_of_radio() { # radio name -> 2g|5g
  local b h
  b=$(uci -q get wireless.$1.band)
  case "$b" in 2g|5g|6g) echo "$b"; return;; esac
  h=$(uci -q get wireless.$1.hwmode)
  case "$h" in 11a) echo 5g;; *) echo 2g;; esac
}

report() { # writes the check-in body to $1
  local f="$1" ifn ch tp ssid band
  {
    echo "host=$(uci -q get system.@system[0].hostname)"
    echo "board=$(cat /tmp/sysinfo/board_name 2>/dev/null)"
    echo "uptime=$(cut -d. -f1 /proc/uptime)"
    echo "ip=$(ip -4 -o addr show br-lan 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
    echo "applied=$(cat $STATE/version 2>/dev/null)"
    for ifn in $(iwinfo 2>/dev/null | awk '/ESSID/ {print $1}'); do
      ch=$(iwinfo "$ifn" info 2>/dev/null | sed -n 's/.*Channel: \([0-9]*\).*/\1/p' | head -1)
      tp=$(iwinfo "$ifn" info 2>/dev/null | sed -n 's/.*Tx-Power: \([0-9]*\).*/\1/p' | head -1)
      ssid=$(iwinfo "$ifn" info 2>/dev/null | sed -n 's/.*ESSID: "\(.*\)".*/\1/p' | head -1)
      band=2g; [ "${ch:-0}" -gt 14 ] && band=5g
      echo "radio|$band|${ch:-0}|${tp:-0}"
      iwinfo "$ifn" assoclist 2>/dev/null | awk -v b="$band" -v s="$ssid" '/^[0-9A-Fa-f][0-9A-Fa-f]:/ {print "client|" tolower($1) "|" b "|" $2 "|" s}'
    done | sort -u
  } > "$f"
}

enc_of() {
  case "$1" in open) echo none;; wpa2) echo psk2+ccmp;; wpa2-wpa3) echo sae-mixed;; wpa3) echo sae;; *) echo psk2+ccmp;; esac
}

apply() { # config file
  local f="$1" country roaming mdid r band ch tp n id name sec key hid bands
  country=$(sed -n 's/^country=//p' "$f"); roaming=$(sed -n 's/^roaming=//p' "$f"); mdid=$(sed -n 's/^mdid=//p' "$f")
  for n in $(uci show wireless 2>/dev/null | sed -n 's/^wireless\.\(wlc_[A-Za-z0-9_]*\)=wifi-iface/\1/p'); do uci -q delete wireless.$n; done
  for r in $(uci show wireless 2>/dev/null | sed -n 's/^wireless\.\(radio[0-9]*\)=wifi-device/\1/p'); do
    band=$(band_of_radio $r)
    [ "$band" = 6g ] && continue
    ch=auto; tp=
    eval "$(awk -F'|' -v b="$band" '$1=="radio" && $2==b {print "ch=\"" $3 "\"; tp=\"" $4 "\""}' "$f")"
    uci set wireless.$r.disabled=0
    uci set wireless.$r.country="$country"
    uci set wireless.$r.channel="${ch:-auto}"
    if [ -n "$tp" ]; then uci set wireless.$r.txpower="$tp"; else uci -q delete wireless.$r.txpower; fi
    while IFS='|' read -r kind id name sec key hid bands; do
      [ "$kind" = ssid ] || continue
      [ "$bands" = both ] || [ "$bands" = "$band" ] || continue
      n="wlc_${id}_${r}"
      uci set wireless.$n=wifi-iface
      uci set wireless.$n.device="$r"
      uci set wireless.$n.mode=ap
      uci set wireless.$n.network=lan
      uci set wireless.$n.ssid="$name"
      uci set wireless.$n.encryption="$(enc_of "$sec")"
      [ "$sec" = open ] || uci set wireless.$n.key="$key"
      uci set wireless.$n.hidden="$hid"
      uci set wireless.$n.ieee80211k=1
      uci set wireless.$n.bss_transition=1
      if [ "$roaming" = 1 ] && [ "$sec" != open ]; then
        uci set wireless.$n.ieee80211r=1
        uci set wireless.$n.mobility_domain="$mdid"
        uci set wireless.$n.ft_over_ds=0
        uci set wireless.$n.ft_psk_generate_local=1
      fi
    done < "$f"
  done
  uci commit wireless
  wifi reload >/dev/null 2>&1
}

once() {
  load; MAC=$(mac_of)
  local body=/tmp/wlc.body resp=/tmp/wlc.resp cfg=/tmp/wlc.cfg adopted version url have
  report "$body"
  url=$(signed_url /wlc/ap/checkin "$body")
  fetch "$url" "$resp" "$body" || { log "controller not reachable at $CONTROLLER"; return 1; }
  adopted=$(sed -n 's/^adopted=//p' "$resp"); version=$(sed -n 's/^version=//p' "$resp")
  [ "$adopted" = 1 ] || { echo "waiting to be adopted"; return 0; }
  have=$(cat $STATE/version 2>/dev/null)
  if [ -n "$version" ] && [ "$version" != "$have" ]; then
    : > /tmp/wlc.empty
    url=$(signed_url /wlc/ap/config /tmp/wlc.empty)
    fetch "$url" "$cfg" || { log "could not get config"; return 1; }
    grep -q '^country=' "$cfg" || { log "config looks wrong, not applying"; return 1; }
    apply "$cfg" && { mkdir -p $STATE; echo "$version" > $STATE/version; log "applied config $version"; }
  fi
}

run() { while :; do once >/dev/null 2>&1; sleep "${INTERVAL:-30}"; done; }

install_pkgs() {
  # the stock wpad-basic cannot do WPA3 or fast roaming, so swap it for the full build
  if command -v apk >/dev/null 2>&1; then
    apk update >/dev/null 2>&1; apk del wpad-basic-mbedtls wpad-basic-wolfssl wpad-basic >/dev/null 2>&1; apk add wpad-mbedtls
  elif command -v opkg >/dev/null 2>&1; then
    opkg update >/dev/null 2>&1; opkg remove wpad-basic-mbedtls wpad-basic-wolfssl wpad-basic >/dev/null 2>&1; opkg install wpad-mbedtls
  else
    log "no package manager found, skipping wpad"; return 1
  fi
}

make_dumb_ap() {
  # Turns the box into a plain access point: both ports bridged, address from your router by DHCP,
  # no DHCP server, no NAT, no firewall. Only done when the layout is the stock OpenWrt one.
  local dev
  dev=$(uci show network 2>/dev/null | sed -n "s/^network\.\([^.]*\)\.name='br-lan'/\1/p" | head -1)
  if [ -z "$dev" ] || ! uci -q get network.lan >/dev/null || ! uci -q get network.wan >/dev/null; then
    log "network layout is not the stock one, leaving it alone. Make it a dumb AP by hand."; return 1
  fi
  uci -q get network.$dev.ports | grep -qw wan || uci add_list network.$dev.ports='wan'
  uci -q delete network.wan; uci -q delete network.wan6
  uci set network.lan.proto=dhcp
  uci -q delete network.lan.ipaddr; uci -q delete network.lan.netmask; uci -q delete network.lan.gateway; uci -q delete network.lan.ip6assign
  uci set dhcp.lan.ignore=1
  uci commit network; uci commit dhcp
  /etc/init.d/firewall disable >/dev/null 2>&1; /etc/init.d/odhcpd disable >/dev/null 2>&1
}

write_init() {
  cat > /etc/init.d/wlc-agent <<'INIT'
#!/bin/sh /etc/rc.common
START=95
USE_PROCD=1
start_service() {
  procd_open_instance
  procd_set_param command /usr/sbin/wlc-agent run
  procd_set_param respawn
  procd_close_instance
}
INIT
  chmod +x /etc/init.d/wlc-agent
}

case "$1" in
  install)
    [ "$(id -u)" = 0 ] || { echo "run as root on the access point"; exit 1; }
    [ -f /etc/openwrt_release ] || { echo "this is not OpenWrt"; exit 1; }
    URL="${2%/}"; K="$3"
    [ -n "$URL" ] && [ -n "$K" ] || { echo "usage: sh agent.sh install http://<controller>:8090 <key>"; exit 1; }
    # the controller address and key are only written once the controller answers a signed check-in
    cp "$0" $BIN && chmod +x $BIN
    printf 'CONTROLLER=%s\nKEY=%s\nINTERVAL=30\n' "$URL" "$K" > $CONF; chmod 600 $CONF
    install_pkgs || echo "!! could not install wpad-mbedtls. WPA3 and fast roaming will not work. Check that this box has internet (WAN port plugged into your router)."
    write_init
    /etc/init.d/wlc-agent enable
    /etc/init.d/wlc-agent restart
    if [ "${DUMB_AP:-1}" = 1 ]; then
      echo "Switching to access point mode. This box will get an address from your router by DHCP and drop this SSH session."
      echo "Find it in the controller under Wireless, then press Adopt. (Hold reset 10 s if it never shows up.)"
      if make_dumb_ap; then ( sleep 3; /etc/init.d/network restart ) >/dev/null 2>&1 & fi
    fi
    echo "wlc-agent installed"
    ;;
  run) load; run;;
  once) once;;
  status)
    load; echo "controller: $CONTROLLER"; echo "mac: $(mac_of)"; echo "config version applied: $(cat $STATE/version 2>/dev/null || echo none)"
    once;;
  uninstall)
    /etc/init.d/wlc-agent stop 2>/dev/null; /etc/init.d/wlc-agent disable 2>/dev/null
    rm -f /etc/init.d/wlc-agent $BIN $CONF; rm -rf $STATE; echo "removed (network settings were not reverted)";;
  *) sed -n '2,10p' "$0";;
esac
