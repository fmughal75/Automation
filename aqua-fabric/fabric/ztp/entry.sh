#!/bin/sh
# DHCP for registered switches only, plus the HTTPS server that hands out configs.
set -eu
dnsmasq --keep-in-foreground --port=0 --log-dhcp --log-facility=- \
  --bind-interfaces --interface=eth0 \
  --dhcp-range="${ZTP_NET},static,${ZTP_MASK}" --dhcp-ignore='tag:!known' \
  --dhcp-hostsfile=/data/hosts.conf --dhcp-optsfile=/data/options.conf \
  --dhcp-leasefile=/leases/dnsmasq.leases --no-ping &
D=$!
python3 /app/ztp_server.py &
P=$!
trap 'kill $D $P 2>/dev/null; exit 0' TERM INT
# if either half dies the container stops, and Docker restarts it
while kill -0 $D 2>/dev/null && kill -0 $P 2>/dev/null; do sleep 2 & wait $!; done
echo "one half of the ZTP server stopped, leaving so that Docker restarts it" >&2
kill $D $P 2>/dev/null || true
exit 1
