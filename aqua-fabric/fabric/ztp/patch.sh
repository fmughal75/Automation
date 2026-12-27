#!/bin/sh
# Patch panel. Each cable is a two-port bridge inside this container. Safe to run again after a cable is added.
# Bay n:  spine1 port = eth(2n-1)  <->  eth(10n+1) = new switch Ethernet1
#         spine2 port = eth(2n)    <->  eth(10n+2) = new switch Ethernet2
set -eu
no6() { f=/proc/sys/net/ipv6/conf/$1/disable_ipv6; if [ -w $f ]; then echo 1 > $f; fi; }
n=1
while [ $n -le 4 ]; do
  for s in 1 2; do
    a=eth$((2 * n - 2 + s)); b=eth$((10 * n + s)); br=bay$n-$s
    [ -d /sys/class/net/$a ] || continue
    [ -d /sys/class/net/$br ] || ip link add $br type bridge stp_state 0 forward_delay 0
    echo 65528 > /sys/class/net/$br/bridge/group_fwd_mask      # let LLDP through, a plain bridge eats it
    for p in $a $b; do
      [ -d /sys/class/net/$p ] || continue
      ip link set $p master $br up
      no6 $p
    done
    no6 $br
    ip link set $br up
  done
  n=$((n + 1))
done
ip -br link | grep -E '^(bay|eth)' || true
