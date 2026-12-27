"""Wireless controller for OpenWrt access points. Python 3 standard library only.
APs run wlc-agent (agent.sh). They check in every 30 s over HTTP with a keyed hash, show up as 'pending',
get adopted in the dashboard, then pull their config (SSIDs, roaming, radio settings) and apply it with uci."""
import hashlib, json, os, re, secrets, threading, time

ONLINE_SECS = 90
MAX_SSIDS = 8
SECURITY = ("open", "wpa2", "wpa2-wpa3", "wpa3")
BANDS = ("both", "2g", "5g")
CH5 = {36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}


class WlcError(Exception):
    pass


def sha(s):
    return hashlib.sha256(s if isinstance(s, bytes) else s.encode()).hexdigest()


def sign(key, ts, mac, body):
    inner = sha(key.encode() + str(ts).encode() + b"\n" + mac.encode() + b"\n" + body)
    return sha(key + inner)


def norm_mac(m):
    m = str(m).strip().lower().replace("-", ":")
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", m):
        raise WlcError("bad MAC address")
    return m


def clean_text(v, what, lo, hi):
    v = str(v)
    if not lo <= len(v) <= hi or any(c in v for c in "|\n\r\t\x00"):
        raise WlcError("%s must be %d to %d characters and cannot contain the | character" % (what, lo, hi))
    return v


def check_ssid(s, i):
    name = clean_text(s.get("name", ""), "SSID name", 1, 32)
    sec = s.get("security", "wpa2-wpa3")
    if sec not in SECURITY:
        raise WlcError("security must be one of " + ", ".join(SECURITY))
    psk = str(s.get("psk", ""))
    if sec != "open":
        psk = clean_text(psk, "passphrase", 8, 63)
    else:
        psk = ""
    bands = s.get("bands", "both")
    if bands not in BANDS:
        raise WlcError("bands must be both, 2g or 5g")
    return {"id": int(s.get("id") or i + 1), "name": name, "security": sec, "psk": psk, "hidden": bool(s.get("hidden")),
            "bands": bands, "enabled": s.get("enabled", True) is not False}


def check_radio(band, o):
    ch = str(o.get("channel", "auto") or "auto")
    if ch != "auto":
        if not ch.isdigit() or (band == "2g" and not 1 <= int(ch) <= 13) or (band == "5g" and int(ch) not in CH5):
            raise WlcError("channel %s is not valid on %s" % (ch, band))
    tp = str(o.get("txpower", "") or "")
    if tp and (not tp.isdigit() or not 1 <= int(tp) <= 30):
        raise WlcError("transmit power must be 1 to 30 dBm, or empty for the default")
    return {"channel": ch, "txpower": tp}


class Wlc:
    def __init__(self, path):
        self.path, self.lock = path, threading.RLock()
        self.s = {"key": secrets.token_hex(12), "country": "CA", "roaming": True, "mdid": secrets.token_hex(2),
                  "ssids": [{"id": 1, "name": "Lab-WiFi", "security": "wpa2-wpa3", "psk": secrets.token_urlsafe(9),
                             "hidden": False, "bands": "both", "enabled": True}], "aps": {}}
        try:
            d = json.load(open(path))
            self.s.update(d)
        except Exception:
            self._save()

    def _save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(self.s, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    # ---------- what the APs talk to ----------
    def verify(self, mac, ts, sig, body):
        try:
            mac = norm_mac(mac)
            if abs(time.time() - int(ts)) > 3600:
                return None
        except (WlcError, ValueError):
            return None
        want = sign(self.s["key"], ts, mac, body)
        return mac if secrets.compare_digest(want, str(sig)) else None

    def checkin(self, mac, body, ip=""):
        now = time.time()
        info = {"radios": {}, "clients": []}
        for ln in body.decode("utf-8", "replace").splitlines()[:600]:
            p = ln.split("|")
            if ln.startswith("host=") or ln.startswith("board=") or ln.startswith("applied=") or ln.startswith("uptime=") or ln.startswith("ip="):
                k, _, v = ln.partition("=")
                info[k] = v[:80]
            elif p[0] == "radio" and len(p) >= 4:
                info["radios"][p[1][:3]] = {"channel": p[2][:5], "txpower": p[3][:5]}
            elif p[0] == "client" and len(p) >= 5:
                info["clients"].append({"mac": p[1][:17], "radio": p[2][:3], "signal": p[3][:6], "ssid": p[4][:32]})
        with self.lock:
            aps = self.s["aps"]
            ap = aps.get(mac)
            if ap is None:
                if len(aps) >= 50:
                    return {"adopted": 0, "version": "", "interval": 30}
                ap = aps[mac] = {"mac": mac, "name": "ap-" + mac[-5:].replace(":", ""), "status": "pending", "first_seen": now,
                                 "overrides": {"2g": {"channel": "auto", "txpower": ""}, "5g": {"channel": "auto", "txpower": ""}}}
            ap.update({"last_seen": now, "ip": ip or info.get("ip", ""), "host": info.get("host", ""), "board": info.get("board", ""),
                       "uptime": info.get("uptime", ""), "applied": info.get("applied", ""), "radios": info["radios"], "clients": info["clients"][:200]})
            self._save()
            ver = self.render(mac)[0] if ap["status"] == "adopted" else ""
            return {"adopted": 1 if ap["status"] == "adopted" else 0, "version": ver, "interval": 30}

    def render(self, mac):
        with self.lock:
            ap = self.s["aps"][mac]
            L = ["country=" + self.s["country"], "roaming=%d" % (1 if self.s["roaming"] else 0), "mdid=" + self.s["mdid"]]
            for s in self.s["ssids"]:
                if s["enabled"]:
                    L.append("|".join(["ssid", str(s["id"]), s["name"], s["security"], s["psk"], "1" if s["hidden"] else "0", s["bands"]]))
            for b in ("2g", "5g"):
                o = ap["overrides"].get(b, {})
                L.append("|".join(["radio", b, o.get("channel", "auto"), o.get("txpower", "")]))
            body = "\n".join(L) + "\n"
            return sha(body)[:12], body

    # ---------- what the dashboard does ----------
    def view(self):
        now = time.time()
        with self.lock:
            aps = []
            for ap in sorted(self.s["aps"].values(), key=lambda a: a["name"]):
                a = dict(ap)
                a["online"] = now - ap.get("last_seen", 0) < ONLINE_SECS
                a["ago"] = int(now - ap.get("last_seen", now))
                if ap["status"] == "adopted":
                    a["in_sync"] = ap.get("applied") == self.render(ap["mac"])[0]
                aps.append(a)
            return {"key": self.s["key"], "country": self.s["country"], "roaming": self.s["roaming"], "ssids": self.s["ssids"], "aps": aps,
                    "clients": sum(len(a.get("clients", [])) for a in aps if a["online"])}

    def summary(self):
        now = time.time()
        with self.lock:
            ad = [a for a in self.s["aps"].values() if a["status"] == "adopted"]
            return {"adopted": len(ad), "pending": sum(1 for a in self.s["aps"].values() if a["status"] == "pending"),
                    "online": sum(1 for a in ad if now - a.get("last_seen", 0) < ONLINE_SECS),
                    "offline": [a["name"] for a in ad if now - a.get("last_seen", 0) >= ONLINE_SECS],
                    "clients": sum(len(a.get("clients", [])) for a in ad if now - a.get("last_seen", 0) < ONLINE_SECS)}

    def set_ssids(self, lst):
        if not isinstance(lst, list) or not 1 <= len(lst) <= MAX_SSIDS:
            raise WlcError("keep between 1 and %d networks" % MAX_SSIDS)
        out = [check_ssid(s, i) for i, s in enumerate(lst)]
        if len({s["name"] for s in out}) != len(out):
            raise WlcError("two networks have the same name")
        for i, s in enumerate(out):
            s["id"] = i + 1
        with self.lock:
            self.s["ssids"] = out
            self._save()

    def set_global(self, country=None, roaming=None):
        with self.lock:
            if country is not None:
                if not re.fullmatch(r"[A-Z]{2}", str(country)):
                    raise WlcError("country is a two-letter code such as CA or US")
                self.s["country"] = country
            if roaming is not None:
                self.s["roaming"] = bool(roaming)
            self._save()

    def adopt(self, mac):
        mac = norm_mac(mac)
        with self.lock:
            if mac not in self.s["aps"]:
                raise WlcError("no such AP")
            self.s["aps"][mac]["status"] = "adopted"
            self._save()

    def remove(self, mac):
        with self.lock:
            self.s["aps"].pop(norm_mac(mac), None)
            self._save()

    def set_ap(self, mac, name=None, radios=None):
        mac = norm_mac(mac)
        with self.lock:
            ap = self.s["aps"].get(mac)
            if not ap:
                raise WlcError("no such AP")
            if name is not None:
                ap["name"] = clean_text(name, "AP name", 1, 32)
            if radios:
                for b in ("2g", "5g"):
                    if b in radios:
                        ap["overrides"][b] = check_radio(b, radios[b])
            self._save()

    def rotate_key(self):
        with self.lock:
            self.s["key"] = secrets.token_hex(12)
            self._save()
