"""Shared by the GPU service, the firewall agent and the benchmark: rule loading, packing, library binding."""
import ctypes, ipaddress, os, random

PROTO = {"any": 0, "icmp": 1, "tcp": 6, "udp": 17}


class Rule(ctypes.Structure):
    _fields_ = [("src_net", ctypes.c_uint32), ("src_mask", ctypes.c_uint32), ("dst_net", ctypes.c_uint32),
                ("dst_mask", ctypes.c_uint32), ("dport_lo", ctypes.c_uint16), ("dport_hi", ctypes.c_uint16),
                ("proto", ctypes.c_uint8), ("action", ctypes.c_uint8), ("pad", ctypes.c_uint16)]


class Pkt(ctypes.Structure):
    _fields_ = [("src", ctypes.c_uint32), ("dst", ctypes.c_uint32), ("sport", ctypes.c_uint16), ("dport", ctypes.c_uint16),
                ("proto", ctypes.c_uint8), ("p0", ctypes.c_uint8), ("p1", ctypes.c_uint8), ("p2", ctypes.c_uint8)]


assert ctypes.sizeof(Rule) == 24 and ctypes.sizeof(Pkt) == 16


def _net(s):
    if s in (None, "any", "*"):
        return 0, 0
    n = ipaddress.ip_network(str(s), strict=False)
    return int(n.network_address), int(n.netmask)


def _ports(d):
    """any | 80 | '80-90' | [80, 443] -> list of (lo, hi)"""
    if d in (None, "any", "*"):
        return [(0, 65535)]
    items = d if isinstance(d, list) else [d]
    out = []
    for it in items:
        s = str(it)
        lo, _, hi = s.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def load_rules(path):
    """Read rules.yml -> (ctypes array, names, default action). Order in the file = priority."""
    import yaml
    data = yaml.safe_load(open(path)) or {}
    rows, names = [], []
    for r in data.get("rules", []):
        sn, sm = _net(r.get("src")); dn, dm = _net(r.get("dst"))
        proto = PROTO[str(r.get("proto", "any")).lower()] if not str(r.get("proto", "any")).isdigit() else int(r["proto"])
        act = 1 if str(r.get("action", "deny")).lower() == "allow" else 0
        for lo, hi in _ports(r.get("dport")):
            rows.append(Rule(sn, sm, dn, dm, lo, hi, proto, act, 0))
            names.append(r.get("name", "rule-%d" % (len(rows) - 1)))
    default = 1 if str(data.get("default", "deny")).lower() == "allow" else 0
    arr = (Rule * max(len(rows), 1))(*rows) if rows else (Rule * 1)()
    return arr, len(rows), names, default


def synthetic(n_total, real_rows, seed=1):
    """n_total rules where the real rules sit LAST. Worst case for a linear scan, same answer for everyone."""
    rnd = random.Random(seed)
    fill = max(0, n_total - len(real_rows))
    rows = []
    for _ in range(fill):
        net = (100 << 24) | (64 << 16) | (rnd.randrange(0, 1 << 16) << 8)      # 100.64.0.0/10 space, never used by the lab
        lo = rnd.randrange(1, 60000)
        rows.append(Rule(net, 0xFFFFFF00, 0, 0, lo, lo + rnd.randrange(0, 20), rnd.choice([6, 17]), 0, 0))
    rows.extend(real_rows)
    return (Rule * len(rows))(*rows), len(rows)


_LENS = (0, 8, 12, 16, 20, 24, 28, 32)


def _mask(l):
    return (0xFFFFFFFF << (32 - l)) & 0xFFFFFFFF if l else 0


def synthetic_diverse(n_total, real_rows, seed=1):
    """n_total rules with mixed prefix lengths (src+dst length >= 32 bits), exact ports, ranges and wildcards, mixed
    protocols, so a hash classifier has dozens of tuples to probe. Real rules last. Same answers for every backend."""
    rnd = random.Random(seed)
    rows = []
    for _ in range(max(0, n_total - len(real_rows))):
        while True:
            ls, ld = rnd.choice(_LENS), rnd.choice(_LENS)
            if ls + ld >= 32:
                break
        sm, dm = _mask(ls), _mask(ld)
        x = rnd.random()
        if x < .5:
            lo = hi = rnd.randrange(1, 65536)
        elif x < .8:
            lo = rnd.randrange(1, 63000); hi = lo + rnd.randrange(1, 2000)
        else:
            lo, hi = 0, 65535
        rows.append(Rule(rnd.getrandbits(32) & sm, sm, rnd.getrandbits(32) & dm, dm, lo, hi, rnd.choice((0, 6, 6, 17)), rnd.getrandbits(1), 0))
    rows.extend(real_rows)
    return (Rule * len(rows))(*rows), len(rows)


def bind(path):
    lib = ctypes.CDLL(path)
    lib.aq_init.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.aq_match_timed.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_float)]
    lib.aq_match.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    lib.aq_device_info.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    return lib


def device_info(lib):
    name = ctypes.create_string_buffer(128); sms = ctypes.c_int(); tps = ctypes.c_int()
    lib.aq_device_info(name, 128, ctypes.byref(sms), ctypes.byref(tps))
    return name.value.decode(), sms.value, tps.value


def match(lib, pkts, count):
    """pkts: ctypes Pkt array. Returns (list of rule indexes or -1, kernel milliseconds)."""
    out = (ctypes.c_int * count)()
    ms = ctypes.c_float(0)
    rc = lib.aq_match_timed(pkts, count, out, ctypes.byref(ms))
    if rc != 0:
        raise RuntimeError("matcher returned %d" % rc)
    return list(out), ms.value


def ip4(s):
    return int(ipaddress.ip_address(s))
