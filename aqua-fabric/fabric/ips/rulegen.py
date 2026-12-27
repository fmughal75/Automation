#!/usr/bin/env python3
"""rulegen.py <mode> <in dir> <rules dir>: turns apps.yml and local.rules into Suricata rules.
mode detect only reports. mode prevent drops what apps.yml blocks and what local.rules finds."""
import re, sys

APPS = {"http", "http2", "tls", "ssh", "dns", "quic", "smb", "rdp", "ftp", "ftp-data", "smtp", "imap", "pop3", "bittorrent-dht", "sip", "mqtt", "telnet", "snmp",
        "ntp", "nfs", "krb5", "ldap", "pgsql", "rfb", "modbus", "dnp3", "enip", "websocket", "tftp", "ike", "mdns", "dhcp", "doh2"}


def parse(text):
    """flow-style lines only, so this needs no YAML library"""
    out = []
    for n, l in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*-\s*\{(.*)\}\s*(#.*)?$", l)
        if not m:
            if l.strip() and not l.lstrip().startswith("#") and l.strip() != "apps:":
                sys.exit(f"apps.yml line {n}: can't read it: {l.strip()[:60]}")
            continue
        r = dict((k.strip(), v.strip().strip("'\"")) for k, _, v in (x.partition(":") for x in m.group(1).split(",")))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,24}", r.get("name", "")):
            sys.exit(f"apps.yml line {n}: the name can only have letters, digits, dot, dash and underscore")
        if r.get("action") not in ("block", "watch"):
            sys.exit(f"apps.yml line {n}: action is block or watch")
        if ("app" in r) == ("site" in r):
            sys.exit(f"apps.yml line {n}: give an app or a site")
        if "app" in r and r["app"] not in APPS:
            sys.exit(f"apps.yml line {n}: unknown app {r['app']}")
        if "site" in r and not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", r["site"]):
            sys.exit(f"apps.yml line {n}: write the site like example.com")
        out.append(r)
    return out


def rules(apps, prevent):
    sid, out = 9001000, []
    for r in apps:
        act = "rejectboth" if prevent and r["action"] == "block" else "alert"
        what = "blocked" if r["action"] == "block" else "seen"
        if "app" in r:
            sid += 1
            out.append(f'{act} ip any any -> any any (msg:"AQUA app {what}: {r["name"]}"; app-layer-protocol:{r["app"]}; threshold:type limit,track by_flow,count 1,seconds 60; classtype:policy-violation; sid:{sid}; rev:1;)')
        else:
            for proto, buf in (("tls", "tls.sni"), ("http", "http.host"), ("quic", "quic.sni")):
                sid += 1
                out.append(f'{act} {proto} any any -> any any (msg:"AQUA site {what}: {r["name"]}"; {buf}; dotprefix; content:".{r["site"]}"; endswith; classtype:policy-violation; sid:{sid}; rev:1;)')
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    mode, src, dst = sys.argv[1:]
    if mode not in ("detect", "prevent"):
        sys.exit("mode is detect or prevent")
    prevent = mode == "prevent"
    a = rules(parse(open(f"{src}/apps.yml").read()), prevent)
    loc = open(f"{src}/local.rules").read()
    open(f"{dst}/apps.rules", "w").write(a)
    open(f"{dst}/local.rules", "w").write(re.sub(r"^alert ", "drop ", loc, flags=re.M) if prevent else loc)
    print(f"{a.count('sid:')} application rules, mode {mode}")
