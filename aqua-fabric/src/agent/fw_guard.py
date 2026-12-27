#!/usr/bin/env python3
"""AQUA-FW guard. One per firewall, in that firewall's network namespace, next to the agent.
1. Runs conntrackd, which shares the state of open connections with the other firewall over eth3.
2. Watches the agent and both data ports. If the agent stops, or one port loses its cable, it takes the data ports down.
   The leaf and inet1 see the link drop and send everything to the other firewall.
State and drain switch: http://<firewall>:9807/  and  touch /run/drain (planned maintenance)."""
import http.server, json, os, signal, subprocess, sys, threading, time, urllib.request

IN, OUT, SYNC = "eth1", "eth2", "eth3"
LOCAL, PEER = os.environ["SYNC_LOCAL"], os.environ["SYNC_PEER"]
ROUTES = [r.strip() for r in os.environ.get("ROUTES", "").split(";") if r.strip()]     # a port that goes down loses its static routes
EVERY = float(os.environ.get("EVERY", "0.25"))
MISSES = int(os.environ.get("MISSES", "5"))
HOLD = float(os.environ.get("HOLD", "3"))                       # healthy this long before traffic comes back
DRAIN = "/run/drain"
GW = {IN: os.environ.get("GW_IN", ""), OUT: os.environ.get("GW_OUT", "")}      # neighbour behind each port
GW_MISSES = int(os.environ.get("GW_MISSES", "5"))
PEER_URL = os.environ.get("PEER_URL", "")
miss = {IN: 0, OUT: 0}
st = {"state": "starting", "changes": 0, "why": ""}

CONF = """Sync {
  Mode FTFW { DisableExternalCache yes
    StartupResync yes }
  UDP { IPv4_address %s
    IPv4_Destination_Address %s
    Port 3780
    Interface %s
    SndSocketBuffer 1249280
    RcvSocketBuffer 1249280
    Checksum on }
}
General {
  HashSize 8192
  HashLimit 65536
  LogFile off
  Syslog off
  LockFile /run/conntrackd.lock
  UNIX { Path /run/conntrackd.ctl }
  NetlinkBufferSize 2097152
  NetlinkBufferSizeMaxGrowth 8388608
  Filter From Kernelspace {
    Protocol Accept { TCP
      UDP
      ICMP }
    Address Ignore { IPv4_address 127.0.0.1
      IPv4_address 172.20.20.0/24
      IPv4_address 10.255.1.0/31 }
  }
}
"""


def log(m):
    print(time.strftime("%H:%M:%S ") + m, flush=True)


def ip(*a):
    r = subprocess.run(["ip"] + list(a), capture_output=True, text=True)
    return r.returncode == 0


def flags(dev):
    """(admin up, carrier) or None if the port is gone."""
    try:
        up = int(open("/sys/class/net/%s/flags" % dev).read(), 16) & 1
        return bool(up), bool(up) and open("/sys/class/net/%s/carrier" % dev).read().strip() == "1"
    except OSError:
        return None


saved = {}


def port(dev, up):
    f = flags(dev)
    if f is None or f[0] == up:
        return
    if not up:                                                  # keep what was added by hand or by fabric.sh
        r = subprocess.run(["ip", "-4", "route", "show", "dev", dev], capture_output=True, text=True).stdout
        saved[dev] = [l.replace(" linkdown", "").split() for l in r.splitlines() if " via " in l]
    ip("link", "set", dev, "up" if up else "down")
    if up:
        for r in saved.get(dev, []):
            ip("route", "replace", *r, "dev", dev)


def base_routes():
    for r in ROUTES:                                            # "<net> via <gw> dev <port>"
        w = r.split()
        f = flags(w[-1])
        if f and f[0]:
            ip("route", "replace", *w)


last = {"n": -1, "stuck": 0}


def agent_ok():
    """Answers, holds the kernel queue, and is not sitting on waiting packets."""
    try:
        n = int(urllib.request.urlopen("http://127.0.0.1:9806/healthz", timeout=0.4).read())
        q = [l.split() for l in open("/proc/net/netfilter/nfnetlink_queue") if l.split()[0] == "0"]
    except Exception:
        return False
    if not q:
        return False
    waiting = int(q[0][2]) > 0
    last["stuck"] = last["stuck"] + 1 if waiting and n == last["n"] else 0
    last["n"] = n
    return last["stuck"] < 3


def ping_loop(dev):
    """A switch port that is shut down, or a switch that hangs, can leave the link up. So ask the neighbour too."""
    while True:
        f = flags(dev)
        if not f or not f[1]:
            miss[dev] = 0                                       # no link: the link check deals with it
        elif subprocess.run(["ping", "-n", "-c1", "-W0.3", "-I", dev, GW[dev]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            miss[dev] = 0
        else:
            miss[dev] += 1
        time.sleep(0.5 if miss[dev] == 0 else 0.1)


def peer_active():
    try:
        return json.load(urllib.request.urlopen(PEER_URL, timeout=0.5))["state"] == "active"
    except Exception:
        return False


def silent(dev):
    """Neighbour gone. Only acts on it while the other firewall can take over, or once this one has stepped aside."""
    return bool(GW[dev]) and miss[dev] >= GW_MISSES and (st["state"] == "standby" or peer_active())


def setstate(s, why):
    if s != st["state"]:
        log("%s -> %s (%s)" % (st["state"], s, why)); st["changes"] += 1
    st["state"], st["why"] = s, why


def loop():
    bad, good_since, hold = 0, None, HOLD
    while True:
        ok = agent_ok()
        bad = 0 if ok else bad + 1
        drain = os.path.exists(DRAIN)
        i, o = flags(IN), flags(OUT)
        if drain or bad >= MISSES:
            port(IN, False); port(OUT, False); good_since, hold = None, HOLD
            setstate("standby", "drained by hand" if drain else "agent does not answer")
        elif i and i[0] and not i[1]:                           # inside cable lost: outside goes down too, inside stays up to see it return
            port(OUT, False); good_since, hold = None, 0; setstate("standby", "no link on " + IN)
        elif o and o[0] and not o[1]:
            port(IN, False); good_since, hold = None, 0; setstate("standby", "no link on " + OUT)
        elif silent(IN):
            port(OUT, False); good_since, hold = None, 0; setstate("standby", "no answer from %s on %s" % (GW[IN], IN))
        elif silent(OUT):
            port(IN, False); good_since, hold = None, 0; setstate("standby", "no answer from %s on %s" % (GW[OUT], OUT))
        elif i is None or o is None:
            good_since = None; setstate("standby", "a data port is missing")
        elif ok:
            if st["state"] in ("active", "starting") and i[0] and o[0]:
                setstate("active", "agent and both ports are fine")
            else:
                good_since = good_since or time.monotonic()
                if time.monotonic() - good_since >= hold:
                    port(OUT, True); port(IN, True); base_routes(); time.sleep(0.2)
                    i, o = flags(IN), flags(OUT)
                    if i[1] and o[1]:
                        setstate("active", "agent and both ports are fine")
        time.sleep(EVERY)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/metrics":
            b = "# TYPE aqua_fw_active gauge\naqua_fw_active %d\n# TYPE aqua_fw_sync_up gauge\naqua_fw_sync_up %d\n# TYPE aqua_fw_changes_total counter\naqua_fw_changes_total %d\n" % (
                st["state"] == "active", ctd.poll() is None, st["changes"])
        else:
            b = json.dumps(dict(st, sync=ctd.poll() is None))
        b = b.encode()
        self.send_response(200); self.send_header("Content-Type", "text/plain; version=0.0.4" if self.path == "/metrics" else "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def log_message(self, *a):
        pass


def bye(*_):
    ctd.terminate(); sys.exit(0)


if __name__ == "__main__":
    open("/run/conntrackd.conf", "w").write(CONF % (LOCAL, PEER, SYNC))
    for f in ("/run/conntrackd.lock", "/run/conntrackd.ctl", DRAIN):
        if os.path.exists(f):
            os.remove(f)
    ctd = subprocess.Popen(["conntrackd", "-C", "/run/conntrackd.conf"])
    signal.signal(signal.SIGTERM, bye)
    threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", 9807), H).serve_forever, daemon=True).start()
    for d in (IN, OUT):
        if GW[d]:
            threading.Thread(target=ping_loop, args=(d,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    ctd.wait()
    log("conntrackd stopped, leaving so Docker starts both again")
    sys.exit(1)
