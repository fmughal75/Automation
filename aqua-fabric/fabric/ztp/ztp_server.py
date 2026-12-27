#!/usr/bin/env python3
"""HTTPS side of zero-touch provisioning. Read-only for switches, apart from their own status reports.
  GET  /bootstrap         the script a new switch runs
  GET  /config/<serial>   its AVD-built config, only for a registered serial, from its own address, while its window is open
  POST /status/<serial>   {"state": "...", "detail": "..."}
  GET  /healthz"""
import hashlib, http.server, json, os, re, ssl, sys, threading, time

DATA = os.environ.get("ZTP_DATA", "/data")
STATE = os.environ.get("ZTP_STATE", "/state")
PORT = int(os.environ.get("ZTP_PORT", "8443"))
SERIAL = re.compile(r"^[A-Za-z0-9-]{4,40}$")
STATES = {"dhcp", "bootstrap", "config-received", "applying", "joined", "failed", "already"}
lock = threading.Lock()


def devices():
    with open(f"{DATA}/devices.json") as f:
        return json.load(f)


def event(serial, ip, state, detail=""):
    detail = re.sub(r"[^\x20-\x7e]", " ", str(detail))[:300]
    line = json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ts": time.time(),
                       "serial": serial, "ip": ip, "state": state, "detail": detail})
    with lock, open(f"{STATE}/events.jsonl", "a") as f:
        f.write(line + "\n")
    print(line, flush=True)


class H(http.server.BaseHTTPRequestHandler):
    server_version = "aqua-ztp"
    sys_version = ""
    timeout = 15

    def out(self, code, body=b"", ctype="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def who(self, serial, window):
        """-> device dict, or None after sending the refusal"""
        ip = self.client_address[0]
        if not SERIAL.match(serial):
            self.out(400, "bad serial\n")
            return None
        d = devices().get(serial)
        why = None
        if not d:
            why = "serial not registered"
        elif d["ip"] != ip:
            why = "request came from another address"
        elif window and time.time() > d.get("open_until", 0):
            why = "join window is closed"
        if why:
            event(serial, ip, "refused", why)
            self.out(403, why + "\n")
            return None
        return d

    def do_GET(self):
        if self.path == "/healthz":
            return self.out(200, "ok\n")
        if self.path == "/bootstrap":
            return self.out(200, open(f"{DATA}/bootstrap.py", "rb").read(), "text/x-python")
        if self.path.startswith("/config/"):
            serial = self.path[8:]
            d = self.who(serial, True)
            if not d:
                return
            b = open(f"{DATA}/configs/{os.path.basename(d['config'])}", "rb").read()
            sha = hashlib.sha256(b).hexdigest()
            if sha != d["sha256"]:                      # the file changed after it was approved
                event(serial, self.client_address[0], "refused", "config on disk is not the approved one")
                return self.out(409, "config is not the approved one\n")
            event(serial, self.client_address[0], "config-sent", f"{d['name']}, {len(b)} bytes, sha256 {sha[:12]}")
            return self.out(200, b, "text/plain", {"X-Config-Sha256": sha, "X-Device-Name": d["name"]})
        self.out(404, "not here\n")

    def do_POST(self):
        if not self.path.startswith("/status/"):
            return self.out(404, "not here\n")
        serial = self.path[8:]
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2000:
            return self.out(413, "too long\n")
        raw = self.rfile.read(n)
        if not self.who(serial, False):
            return
        try:
            m = json.loads(raw)
            assert m["state"] in STATES
        except Exception:
            return self.out(400, "bad status\n")
        event(serial, self.client_address[0], m["state"], m.get("detail", ""))
        self.out(200, "ok\n")

    def log_message(self, *a):
        pass


class S(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, handler, ctx):
        self.ctx = ctx
        super().__init__(addr, handler)

    def finish_request(self, request, client_address):       # handshake in the worker thread, so one stuck client can't block others
        request.settimeout(10)
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            tls.close()


if __name__ == "__main__":
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(f"{DATA}/tls/server.crt", f"{DATA}/tls/server.key")
    print(f"ztp server on {PORT}, {len(devices())} registered", flush=True)
    S(("0.0.0.0", PORT), H, c).serve_forever()
