#!/usr/bin/env python3
"""Runs on the new switch, downloaded through ZTP. Fetches this switch's own config, checks it, applies it, reports back.
On cEOS (AQUA_LIVE=1) it swaps the running config and rolls back if the result is wrong.
On a real switch in ZTP mode it only writes startup-config, because EOS reboots into it by itself afterwards."""
import ctypes, hashlib, json, os, re, ssl, subprocess, sys, time, urllib.error, urllib.request

FLASH = os.environ.get("AQUA_FLASH", "/mnt/flash")
LIVE = os.environ.get("AQUA_LIVE") == "1"
BASE = os.environ["AQUA_ZTP_URL"]
CTX = ssl.create_default_context(cafile=os.environ["AQUA_CA"])
BEFORE = "aqua-ztp/before.cfg"


def main_netns():
    """The agent works inside the MGMT VRF. EOS's CLI belongs in the main network namespace."""
    try:
        with open("/proc/1/ns/net") as f:
            ctypes.CDLL(None).setns(f.fileno(), 0x40000000)
    except OSError:
        pass


def cli(*cmds, timeout=240):
    r = subprocess.run(["FastCli", "-p", "15", "-c", "\n".join(cmds)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=main_netns, timeout=timeout, universal_newlines=True)
    bad = [l.strip() for l in r.stdout.splitlines() if l.lstrip().startswith("%")]
    return r.returncode == 0 and not bad, r.stdout, bad


def serial():
    return os.environ.get("AQUA_SERIAL") or json.loads(cli("show version | json")[1])["serialNumber"]


SN = serial()


def report(state, detail=""):
    b = json.dumps({"state": state, "detail": detail}).encode()
    for _ in range(3):
        try:
            urllib.request.urlopen(urllib.request.Request(f"{BASE}/status/{SN}", data=b, headers={"Content-Type": "application/json"}), timeout=10, context=CTX).read()
            return
        except Exception as e:
            err = e
            time.sleep(2)
    print("could not report", state, err, flush=True)


def stop(msg):
    print("FAILED:", msg, flush=True)
    report("failed", msg)
    sys.exit(1)


def main():
    report("bootstrap", "script running")
    try:
        r = urllib.request.urlopen(f"{BASE}/config/{SN}", timeout=20, context=CTX)
        cfg, sha, name = r.read(), r.headers.get("X-Config-Sha256"), r.headers.get("X-Device-Name")
    except urllib.error.HTTPError as e:
        stop(f"server refused the config: {e.code} {e.read().decode(errors='replace').strip()}")
    if hashlib.sha256(cfg).hexdigest() != sha:
        stop("config arrived damaged")
    text = cfg.decode()
    m = re.search(r"^hostname (\S+)$", text, re.M)
    if not m or m.group(1) != name:
        stop("config is not for this switch")
    lease = os.environ.get("AQUA_LEASE")
    if lease and not re.search(rf"^\s+ip address {re.escape(lease)}/\d+$", text, re.M):
        stop(f"config doesn't keep the management address {lease}")
    report("config-received", f"{name}, {len(cfg)} bytes")
    if not LIVE:
        with open(f"{FLASH}/startup-config", "wb") as f:
            f.write(cfg)
        report("joined", "startup-config written, switch reboots into it")
        return 0
    end = time.time() + 300      # the CLI answers later than the network does on a switch that is still starting
    while not cli("show version", "show running-config | include ^hostname")[0]:
        if time.time() > end:
            stop("EOS didn't finish starting within 5 minutes")
        time.sleep(3)
    path = f"{FLASH}/aqua-ztp/{name}.cfg"
    with open(path, "wb") as f:
        f.write(cfg)
    os.chmod(path, 0o600)
    ok, _, bad = cli(f"copy running-config flash:{BEFORE}")
    if not ok:
        stop(f"could not save a way back first: {'; '.join(bad)[:180]}")
    report("applying")
    ok, out, bad = cli(f"configure replace flash:aqua-ztp/{name}.cfg")
    if ok:
        ok2, run, _ = cli("show running-config | include ^hostname")
        ok = ok2 and f"hostname {name}" in run
        bad = bad or ([] if ok else ["hostname didn't change"])
    if not ok:
        print(out[-2000:], flush=True)
        back, _, _ = cli(f"configure replace flash:{BEFORE}")
        stop(f"config refused ({'; '.join(bad)[:180]}), {'old config put back' if back else 'AND THE OLD CONFIG COULD NOT BE PUT BACK'}")
    ok, out, bad = cli("write memory")
    if not ok:
        stop(f"applied but not saved: {'; '.join(bad)[:180]}")
    os.remove(path)
    report("joined", f"{name} applied and saved")
    print("applied", name, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
