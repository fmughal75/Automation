#!/usr/bin/env python3
"""Reads what Suricata writes. Keeps a small summary for the dashboard, and sends every file that crossed the firewall to ClamAV.
A bad file's fingerprint goes on the block list, so the firewall stops the next copy. Has no network of its own."""
import collections, glob, json, os, re, socket, struct, subprocess, sys, time

LOG, RULES, CLAM = "/var/log/suricata", "/rules", "/clam/clamd.sock"


def ctl(cmd):
    """tell every Suricata, one per firewall unit"""
    return " ".join(subprocess.run(["suricatasc", "-c", cmd, p], capture_output=True, text=True).stdout.strip()[:100] for p in sorted(glob.glob("/var/run/suricata/cmd*.sock")))



SUM = f"{LOG}/summary.json"
C = {"apps": collections.Counter(), "sites": collections.Counter(), "alerts": collections.Counter()}
S = {"since": time.strftime("%Y-%m-%d %H:%M:%S"), "total": 0, "blocked": 0, "files": 0, "scanned": 0, "bad": 0, "av": "off", "last": [], "last_bad": []}


def scan(path):
    """-> name of what ClamAV found, '' when clean, None when ClamAV doesn't answer"""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    try:
        s.connect(CLAM)
        s.sendall(b"zINSTREAM\0")
        with open(path, "rb") as f:
            while True:
                b = f.read(65536)
                if not b:
                    break
                s.sendall(struct.pack("!I", len(b)) + b)
        s.sendall(struct.pack("!I", 0))
        r = b""
        while not r.endswith(b"\0"):
            b = s.recv(4096)
            if not b:
                break
            r += b
        r = r.rstrip(b"\0").decode(errors="replace")
        m = re.match(r"stream: (.*) FOUND$", r)
        if m:
            return m.group(1)
        return "" if r.endswith("OK") else None
    except OSError:
        return None
    finally:
        s.close()


def block(sha, name):
    p = f"{RULES}/badfiles.list"
    have = open(p).read().split()
    if sha in have:
        return
    with open(p, "a") as f:
        f.write(sha + "\n")
    with open(f"{RULES}/badfiles.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {sha} {name}\n")
    print("blocked", sha, name, ctl("ruleset-reload-nonblocking"), flush=True)


def files():
    """files Suricata has finished with: files/ab/<sha256>. Clean ones are removed at once"""
    for p in glob.glob(f"{LOG}/files/[0-9a-f][0-9a-f]/" + "[0-9a-f]" * 64):
        sha = os.path.basename(p)
        r = scan(p)
        if r is None:
            S["av"] = "off"
            if time.time() - os.path.getmtime(p) > 600:      # nobody is there to look at it, and the disk is not endless
                os.remove(p)
            continue
        S["av"] = "on"
        S["scanned"] += 1
        if r:
            S["bad"] += 1
            S["last_bad"] = ([{"t": time.strftime("%Y-%m-%d %H:%M:%S"), "name": r, "sha256": sha}] + S["last_bad"])[:20]
            block(sha, r)
        os.remove(p)
    for p in glob.glob(f"{LOG}/files/tmp/*"):
        if time.time() - os.path.getmtime(p) > 3600:
            os.remove(p)


def event(e):
    k = e.get("event_type")
    if k == "flow":
        C["apps"][e.get("app_proto") or "unknown"] += 1
    elif k == "tls":
        C["sites"][(e["tls"].get("sni") or e.get("dest_ip", "?"))[:80]] += 1
    elif k == "http":
        C["sites"][(e["http"].get("hostname") or e.get("dest_ip", "?"))[:80]] += 1
    elif k == "fileinfo":
        S["files"] += 1
    elif k == "alert":
        a = e["alert"]
        S["total"] += 1
        S["blocked"] += a.get("action") == "blocked"
        C["alerts"][a["signature"][:100]] += 1
        S["last"] = ([{"t": e["timestamp"][:19].replace("T", " "), "what": a["signature"][:140], "from": e.get("src_ip"), "to": e.get("dest_ip"), "port": e.get("dest_port"),
                       "app": e.get("app_proto"), "action": a.get("action"), "severity": a.get("severity")}] + S["last"])[:40]


def main():
    p, f, ino = f"{LOG}/eve.json", None, None
    while True:
        try:
            st = os.stat(p)
            if f is None or st.st_ino != ino or st.st_size < f.tell():
                f = open(p, "rb")
                ino = st.st_ino
            while True:
                at, line = f.tell(), f.readline()
                if not line.endswith(b"\n"):                 # nothing more, or half a line that comes later
                    f.seek(at)
                    break
                try:
                    event(json.loads(line))
                except (ValueError, KeyError):
                    pass
            if st.st_size > 200_000_000:                     # keep one old file, 200 MB at most
                os.replace(p, p + ".1")
                ctl("reopen-log-files")
                f = None
        except FileNotFoundError:
            pass
        files()
        d = dict(S, now=time.strftime("%Y-%m-%d %H:%M:%S"), **{k: v.most_common(15) for k, v in C.items()})
        with open(SUM + ".new", "w") as o:
            json.dump(d, o)
        os.replace(SUM + ".new", SUM)
        time.sleep(2)


if __name__ == "__main__":
    main()
