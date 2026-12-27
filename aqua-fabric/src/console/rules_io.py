"""Reader, writer and what-if matcher for the AQUA-FW rules.yml (flow-style rule lines only, no pyyaml needed)."""
import ipaddress, re

PROTO = {"any": 0, "icmp": 1, "tcp": 6, "udp": 17}
LINE = re.compile(r"^\s*-\s*\{(.*)\}\s*(#.*)?$")
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,24}$")


class RulesError(Exception):
    pass


def _split(s):
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch == "[": depth += 1
        if ch == "]": depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur); cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


def _val(v):
    v = v.strip().strip("'\"")
    if v.startswith("["):
        return [x.strip().strip("'\"") for x in v.strip("[]").split(",") if x.strip()]
    return v


def parse(text):
    """-> dict(header=[comment lines], default='deny', rules=[{name,src,dst,proto,dport,action}])"""
    header, rules, default, seen_default, in_rules = [], [], "deny", False, False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            if not seen_default and not in_rules:
                header.append(line)
            continue
        m = re.match(r"^default:\s*(\w+)\s*(#.*)?$", line)
        if m:
            default, seen_default = m.group(1).lower(), True
            continue
        if re.match(r"^rules:\s*(#.*)?$", line):
            in_rules = True
            continue
        m = LINE.match(line)
        if m and in_rules:
            r = {}
            for kv in _split(m.group(1)):
                if ":" not in kv:
                    raise RulesError("line %d: cannot read '%s'" % (n, kv.strip()))
                k, v = kv.split(":", 1)
                r[k.strip()] = _val(v)
            rules.append(r)
            continue
        raise RulesError("line %d: this editor cannot read it: %s" % (n, line.strip()[:70]))
    if default not in ("allow", "deny"):
        raise RulesError("default must be allow or deny")
    return {"header": header, "default": default, "rules": rules}


def check_rule(r, i=0):
    """Return a clean copy or raise RulesError."""
    out = {}
    name = str(r.get("name") or "rule-%d" % i)
    if not NAME.match(name):
        raise RulesError("rule %d: name can only use letters, digits, dot, dash, underscore (max 24)" % (i + 1))
    out["name"] = name
    for k in ("src", "dst"):
        v = str(r.get(k) or "any").strip()
        if v not in ("any", "*"):
            try:
                ipaddress.IPv4Network(v, strict=False)
            except Exception:
                raise RulesError("rule %s: %s '%s' is not an IPv4 address or prefix" % (name, k, v))
            out[k] = v
    proto = str(r.get("proto") or "any").lower()
    if proto not in PROTO and not proto.isdigit():
        raise RulesError("rule %s: proto must be any, icmp, tcp, udp or a number" % name)
    out["proto"] = proto
    dp = r.get("dport")
    if dp not in (None, "", "any", "*"):
        items = dp if isinstance(dp, list) else [x for x in re.split(r"[,\s]+", str(dp)) if x]
        for it in items:
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", str(it))
            if not m or not (0 <= int(m.group(1)) <= int(m.group(2) or m.group(1)) <= 65535):
                raise RulesError("rule %s: bad port '%s'" % (name, it))
        out["dport"] = [str(x) for x in items]
    act = str(r.get("action") or "deny").lower()
    if act not in ("allow", "deny"):
        raise RulesError("rule %s: action must be allow or deny" % name)
    out["action"] = act
    return out


def emit(doc):
    head = doc.get("header") or ["# AQUA-FW policy. First match wins, top to bottom."]
    lines = list(head) + ["default: %s" % doc["default"], "rules:"]
    for r in doc["rules"]:
        parts = ["name: %s" % r["name"]]
        for k in ("src", "dst"):
            if k in r: parts.append("%s: %s" % (k, r[k]))
        parts.append("proto: %s" % r["proto"])
        if "dport" in r:
            d = r["dport"]
            parts.append("dport: %s" % (d[0] if len(d) == 1 else "[" + ", ".join(d) + "]"))
        parts.append("action: %s" % r["action"])
        lines.append("  - { " + ", ".join(parts) + " }")
    return "\n".join(lines) + "\n"


def _net(s):
    if s in (None, "any", "*"):
        return 0, 0
    n = ipaddress.IPv4Network(s, strict=False)
    return int(n.network_address), int(n.netmask)


def match(doc, src, dst, proto, dport):
    """First match wins. Same rule semantics as the agent. Returns (action, rule name or None)."""
    ip_s, ip_d = int(ipaddress.IPv4Address(src)), int(ipaddress.IPv4Address(dst))
    p = PROTO[proto] if proto in PROTO else int(proto)
    for r in doc["rules"]:
        sn, sm = _net(r.get("src")); dn, dm = _net(r.get("dst"))
        rp = r["proto"]; rp = PROTO[rp] if rp in PROTO else int(rp)
        if (ip_s & sm) != sn or (ip_d & dm) != dn or (rp and rp != p):
            continue
        ports = r.get("dport")
        if ports:
            ok = False
            for it in ports:
                lo, _, hi = str(it).partition("-")
                if int(lo) <= dport <= int(hi or lo):
                    ok = True
            if not ok:
                continue
        return r["action"], r["name"]
    return doc["default"], None
