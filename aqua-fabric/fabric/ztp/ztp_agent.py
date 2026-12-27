#!/usr/bin/env python3
"""Stand-in for the ZTP step that Arista hardware does by itself when it has no config.
cEOS in containerlab always starts with a small management config, so EOS's own ZTP doesn't run there. This does the same job:
  1. a full DHCP exchange (discover, offer, request, ack) from the management port, identifying itself by serial number
  2. takes the boot file address from DHCP option 67
  3. downloads that script and runs it
Only the lab's CA is trusted. Standard library only, because it runs on the switch."""
import ctypes, fcntl, json, os, random, re, socket, ssl, struct, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
FLASH = os.environ.get("AQUA_FLASH", "/mnt/flash")
WORK = f"{FLASH}/aqua-ztp"
CA = os.environ.get("AQUA_CA", f"{HERE}/ca.crt")
TRIES = int(os.environ.get("AQUA_TRIES", "60"))
MAGIC = b"\x63\x82\x53\x63"


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def enter_mgmt_netns():
    """The management port lives in its own VRF, which EOS builds as a Linux network namespace called ns-<VRF>."""
    if os.environ.get("AQUA_IN_NS"):
        return
    vrf = os.environ.get("CLAB_MGMT_VRF") or "MGMT"
    for _ in range(90):                                  # EOS creates it a while after boot
        r = subprocess.run(["ip", "netns", "list"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
        names = [l.split()[0] for l in r.stdout.splitlines() if l.strip()]
        if f"ns-{vrf}" in names:
            os.environ["AQUA_IN_NS"] = "1"
            os.execvp("ip", ["ip", "netns", "exec", f"ns-{vrf}", sys.executable, os.path.abspath(__file__)])
        time.sleep(2)
    log(f"no namespace ns-{vrf} after 3 minutes, carrying on in the default one")


def mgmt_if():
    names = [n for n in os.listdir("/sys/class/net") if n != "lo"]
    for want in ("ma0", "eth0", "ma1"):
        if want in names:
            return want
    raise RuntimeError(f"no management port found among {names}")


def main_netns():
    try:
        with open("/proc/1/ns/net") as f:
            ctypes.CDLL(None).setns(f.fileno(), 0x40000000)     # EOS's CLI belongs in the main network namespace
    except OSError:
        pass


def serial_model():
    s = m = None
    try:
        for l in open(f"{FLASH}/ceos-config"):
            k, _, v = l.strip().partition("=")
            if k == "SERIALNUMBER":
                s = v
    except OSError:
        pass
    try:
        r = subprocess.run(["FastCli", "-p", "15", "-c", "show version | json"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, preexec_fn=main_netns, timeout=60, universal_newlines=True)
        j = json.loads(r.stdout)
        s, m = s or j.get("serialNumber"), j.get("modelName")
    except Exception as e:
        log("show version not ready:", e)
    if not s:
        raise RuntimeError("no serial number")
    return s, m or "cEOSLab"


def csum(b):
    if len(b) % 2:
        b += b"\0"
    t = sum(struct.unpack(f"!{len(b)//2}H", b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def opt(code, val):
    return bytes([code, len(val)]) + val


class Dhcp:
    def __init__(self, ifname, serial, model):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        self.s.bind((ifname, 0x0800))
        self.mac = open(f"/sys/class/net/{ifname}/address").read().strip()
        self.hw = bytes.fromhex(self.mac.replace(":", ""))
        self.xid = random.getrandbits(32)
        self.ident = opt(61, b"\0" + serial.encode()) + opt(60, f"Arista;{model};{serial}".encode()) + opt(55, bytes([1, 3, 6, 51, 54, 66, 67]))

    def send(self, mtype, extra=b""):
        b = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, self.xid, 0, 0x8000, b"", b"", b"", b"", self.hw, b"", b"")
        b += MAGIC + opt(53, bytes([mtype])) + self.ident + extra + b"\xff"
        b = b.ljust(300, b"\0")
        udp = struct.pack("!HHHH", 68, 67, 8 + len(b), 0) + b
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), random.getrandbits(16), 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
        h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
        self.s.send(b"\xff" * 6 + self.hw + b"\x08\x00" + h + udp)

    def recv(self, want, wait=5):
        end = time.time() + wait
        while time.time() < end:
            self.s.settimeout(max(0.05, end - time.time()))
            try:
                p = self.s.recv(4096)[14:]
            except socket.timeout:
                break
            if len(p) < 28 or p[9] != 17:
                continue
            u = p[(p[0] & 15) * 4:]
            if struct.unpack("!HH", u[:4]) != (67, 68):
                continue
            b = u[8:]
            if len(b) < 240 or b[0] != 2 or struct.unpack("!I", b[4:8])[0] != self.xid or b[236:240] != MAGIC:
                continue
            o, i = {}, 240
            while i < len(b) and b[i] != 255:
                if b[i] == 0:
                    i += 1
                    continue
                o[b[i]] = o.get(b[i], b"") + b[i + 2:i + 2 + b[i + 1]]
                i += 2 + b[i + 1]
            if o.get(53) == bytes([want]):
                return socket.inet_ntoa(b[16:20]), o
        return None

    def lease(self):
        self.send(1)
        r = self.recv(2)
        if not r:
            return None
        ip, o = r
        self.send(3, opt(50, socket.inet_aton(ip)) + opt(54, o[54]))
        r = self.recv(5)
        return (r[0], r[1].get(67, b"").rstrip(b"\0").decode()) if r else None


def main():
    enter_mgmt_netns()
    os.makedirs(WORK, exist_ok=True)
    lk = open(f"{WORK}/lock", "w")
    try:
        fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("another copy is running")
        return 0
    if os.path.exists(f"{WORK}/joined"):
        log("this switch has joined already, nothing to do")
        return 0
    ctx = ssl.create_default_context(cafile=CA)
    for n in range(1, TRIES + 1):
        try:
            serial, model = serial_model()
            i = mgmt_if()
            log(f"try {n}: serial {serial}, model {model}, port {i}")
            r = Dhcp(i, serial, model).lease()
            if not r:
                raise RuntimeError("no DHCP answer (is this serial registered?)")
            ip, url = r
            log(f"DHCP gave {ip}, boot file {url or 'missing'}")
            if not re.match(r"^https://[0-9.]+:\d+/bootstrap$", url):
                raise RuntimeError(f"boot file address not accepted: {url!r}")
            script = urllib.request.urlopen(url, timeout=15, context=ctx).read()
            p = f"{WORK}/bootstrap.py"
            with open(p, "wb") as f:
                f.write(script)
            env = dict(os.environ, AQUA_ZTP_URL=url.rsplit("/", 1)[0], AQUA_CA=CA, AQUA_LIVE="1", AQUA_SERIAL=serial, AQUA_LEASE=ip, AQUA_FLASH=FLASH)
            rc = subprocess.run([sys.executable, p], env=env).returncode
            if rc == 0:
                open(f"{WORK}/joined", "w").write(time.strftime("%Y-%m-%dT%H:%M:%SZ\n", time.gmtime()))
                log("joined")
                return 0
            log(f"bootstrap ended with code {rc}")
        except Exception as e:
            log("not yet:", e)
        time.sleep(min(30, 5 + n))
    log("gave up")
    return 1


if __name__ == "__main__":
    sys.exit(main())
