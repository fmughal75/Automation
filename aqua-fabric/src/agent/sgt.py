"""Security Group Tag policy for the AQUA-FW agent.
Source IP -> SGT comes from RADIUS (Cisco-AVPair cts:security-group-tag=...). No tag on the source = drop.
Then a small tag-to-tag table decides allow or deny. Flows that pass go on to the normal IP rules (GPU)."""
import ipaddress, threading, time
import yaml


class Sgt:
    def __init__(self, path, resolver=None, clock=time.time):
        d = yaml.safe_load(open(path)) or {}
        self.enabled = bool(d.get("enabled", False))
        self.radius = d.get("radius") or {}
        self.nets = [ipaddress.ip_network(n, strict=False) for n in d.get("lookup_nets", [])]
        self.ttl, self.neg_ttl, self.err_ttl = float(d.get("ttl", 300)), float(d.get("neg_ttl", 30)), float(d.get("err_ttl", 3))
        self.names = {int(k): str(v) for k, v in (d.get("tags") or {}).items()}
        self.matrix = d.get("matrix") or []
        self.default = str(d.get("default", "deny")).lower()
        self.clock = clock
        self.cache = {}                                     # ip string -> (tag, expiry, source)
        self.lock = threading.Lock()
        self.stats = {"hit": 0, "radius_tag": 0, "radius_none": 0, "radius_error": 0}
        self.resolver = resolver or self._radius

    def _radius(self, ip):
        import radius_client as rc
        r = self.radius
        res = rc.authenticate(r["host"], int(r.get("port", 1812)), r["secret"], r.get("user", "labuser"), r.get("password", "change-me-lab"),
                              calling=ip, timeout=float(r.get("timeout_ms", 1500)) / 1000.0)
        return res["tag"] if res["accepted"] else None

    def in_scope(self, ip):
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.nets)

    def tag_of(self, ip):
        """-> int tag, 0 when there is none."""
        if not self.in_scope(ip):
            return 0
        now = self.clock()
        with self.lock:
            e = self.cache.get(ip)
            if e and e[1] > now:
                self.stats["hit"] += 1
                return e[0]
        try:
            t = self.resolver(ip)
        except (OSError, ValueError, KeyError):
            with self.lock:
                self.stats["radius_error"] += 1
                self.cache[ip] = (0, now + self.err_ttl, "error")
            return 0
        with self.lock:
            if t:
                self.stats["radius_tag"] += 1
                self.cache[ip] = (int(t), now + self.ttl, "radius")
            else:
                self.stats["radius_none"] += 1
                self.cache[ip] = (0, now + self.neg_ttl, "radius-none")
        return int(t or 0)

    @staticmethod
    def _m(v, tag):
        if v in (None, "any", "*"):
            return True
        if v in ("unknown", "none"):
            return tag == 0
        return int(v) == tag

    def check(self, src, dst):
        """-> (allow, rule name, src tag, dst tag)"""
        s = self.tag_of(src)
        if s == 0:
            return False, "no-sgt", 0, 0
        d = self.tag_of(dst)
        for i, r in enumerate(self.matrix):
            if self._m(r.get("src"), s) and self._m(r.get("dst"), d):
                ok = str(r.get("action", "deny")).lower() == "allow"
                return ok, "sgt-%s-%s" % (s, d if d else "ext"), s, d
        return self.default == "allow", "sgt-default", s, d

    def bindings(self):
        now = self.clock()
        with self.lock:
            return sorted(({"ip": ip, "tag": t, "name": self.names.get(t, ""), "source": src, "expires_in": int(exp - now)}
                           for ip, (t, exp, src) in self.cache.items() if exp > now), key=lambda b: b["ip"])
