#!/usr/bin/env python3
"""AQUA-FW verdict service. Runs on a GPU node (or anywhere with --backend cpu).
Receives batches of new-flow 5-tuples over UDP, evaluates every rule on the GPU, returns verdicts."""
import argparse, hashlib, os, signal, socket, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aqua_rules as ar

HDR = "!2sBBI"            # magic, type, count, seq
REQ = "!IIBHH"            # src, dst, proto, sport, dport
RSP = "!Bi"               # action (1 allow / 0 deny), rule index or -1
T_REQ, T_RSP, T_PING, T_PONG = 1, 2, 3, 4

ap = argparse.ArgumentParser()
ap.add_argument("--backend", choices=["gpu", "cpu", "cpumt"], default="gpu")
ap.add_argument("--lib", help="path to libaquamatch.so (default: next to this file)")
ap.add_argument("--rules", default="rules.yml")
ap.add_argument("--listen", default="0.0.0.0:9000")
a = ap.parse_args()

here = os.path.dirname(os.path.abspath(__file__))
lib_path = a.lib or os.path.join(here, "libaquamatch.so" if a.backend == "gpu" else "libaquamatch_cpu.so")
lib = ar.bind(lib_path)
state = {}


def load():
    arr, n, names, default = ar.load_rules(a.rules)
    if lib.aq_init(arr, n) != 0:
        raise SystemExit("aq_init failed")
    state.update(arr=arr, n=n, names=names, default=default, md5=hashlib.md5(open(a.rules, 'rb').read()).hexdigest())
    print("rules loaded: %d from %s (default %s)" % (n, a.rules, "allow" if default else "deny"), flush=True)


load()
signal.signal(signal.SIGHUP, lambda *_: load())
name, sms, tps = ar.device_info(lib)
print("backend=%s device=%s sms=%d threads_per_sm=%d resident_threads=%d" % (a.backend, name, sms, tps, sms * tps), flush=True)

host, _, port = a.listen.rpartition(":")
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((host or "0.0.0.0", int(port)))
print("listening on %s" % a.listen, flush=True)

served, flows, t0 = 0, 0, time.time()
while True:
    data, peer = sock.recvfrom(65535)
    try:
        magic, typ, count, seq = struct.unpack_from(HDR, data, 0)
        if magic != b"AQ":
            continue
        if typ == T_PING:
            sock.sendto(struct.pack(HDR, b"AQ", T_PONG, 0, seq) + ("%s|%s" % (a.backend, state["md5"])).encode(), peer)
            continue
        if typ != T_REQ:
            continue
        pk = (ar.Pkt * max(count, 1))()
        off = struct.calcsize(HDR)
        for i in range(count):
            s, d, pr, sp, dp = struct.unpack_from(REQ, data, off); off += struct.calcsize(REQ)
            pk[i].src, pk[i].dst, pk[i].proto, pk[i].sport, pk[i].dport = s, d, pr, sp, dp
        idx, _ = ar.match(lib, pk, count)
        body = bytearray(struct.pack(HDR, b"AQ", T_RSP, count, seq))
        for i in idx:
            act = state["arr"][i].action if i >= 0 else state["default"]
            body += struct.pack(RSP, act, i)
        sock.sendto(bytes(body), peer)
        served += 1; flows += count
    except Exception as e:                      # never die on one bad datagram
        print("bad request from %s: %s" % (peer, e), flush=True)
    if time.time() - t0 > 30:
        print("last 30s: %d requests, %d flows" % (served, flows), flush=True)
        served, flows, t0 = 0, 0, time.time()
