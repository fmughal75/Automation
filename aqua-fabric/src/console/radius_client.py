"""Tiny RADIUS client (RFC 2865), standard library only. PAP login, Calling-Station-Id, Message-Authenticator,
and Cisco-AVPair reading for TrustSec security group tags (cts:security-group-tag=000a-00)."""
import hashlib, hmac, os, socket, struct

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
A_USER, A_PASS, A_NAS_IP, A_VSA, A_CALLING, A_NAS_ID, A_MSGAUTH = 1, 2, 4, 26, 31, 32, 80


def _pap(password, secret, auth):
    pw = password.encode()
    if not pw or len(pw) % 16:
        pw += b"\0" * (16 - len(pw) % 16)
    out, prev = b"", auth
    for i in range(0, len(pw), 16):
        key = hashlib.md5(secret + prev).digest()
        blk = bytes(a ^ b for a, b in zip(pw[i:i + 16], key))
        out += blk
        prev = blk
    return out


def _attr(t, v):
    return struct.pack("!BB", t, len(v) + 2) + v


def build_request(user, password, secret, calling="", nas_ip="0.0.0.0", nas_id="aquafw", ident=None, auth=None):
    secret = secret.encode()
    auth = auth or os.urandom(16)
    ident = os.urandom(1)[0] if ident is None else ident
    attrs = _attr(A_USER, user.encode()) + _attr(A_PASS, _pap(password, secret, auth))
    attrs += _attr(A_NAS_IP, socket.inet_aton(nas_ip)) + _attr(A_NAS_ID, nas_id.encode())
    if calling:
        attrs += _attr(A_CALLING, calling.encode())
    attrs += _attr(A_MSGAUTH, b"\0" * 16)
    pkt = struct.pack("!BBH", ACCESS_REQUEST, ident, 20 + len(attrs)) + auth + attrs
    mac = hmac.new(secret, pkt, hashlib.md5).digest()
    pkt = pkt[:-16] + mac
    return pkt, ident, auth


def parse_attrs(data):
    out, i = [], 0
    while i + 2 <= len(data):
        t, l = data[i], data[i + 1]
        if l < 2 or i + l > len(data):
            break
        out.append((t, data[i + 2:i + l]))
        i += l
    return out


def cisco_avpairs(attrs):
    res = []
    for t, v in attrs:
        if t == A_VSA and len(v) >= 6 and struct.unpack("!I", v[:4])[0] == 9:
            for st, sv in parse_attrs(v[4:]):
                if st == 1:
                    res.append(sv.decode(errors="replace"))
    return res


def sgt_from_avpairs(pairs):
    """'cts:security-group-tag=000a-00' -> 10. None if there is no tag."""
    for p in pairs:
        p = p.strip()
        if p.lower().startswith("cts:security-group-tag="):
            try:
                return int(p.split("=", 1)[1].split("-")[0], 16)
            except ValueError:
                return None
    return None


def check_response(data, req_auth, secret):
    """Verify response authenticator and, if present, Message-Authenticator. Returns (code, attrs) or raises ValueError."""
    secret = secret.encode()
    if len(data) < 20:
        raise ValueError("short reply")
    code, ident, length = struct.unpack("!BBH", data[:4])
    if length > len(data) or length < 20:
        raise ValueError("bad length")
    data = data[:length]
    if hashlib.md5(data[:4] + req_auth + data[20:] + secret).digest() != data[4:20]:
        raise ValueError("bad response authenticator (wrong shared secret?)")
    attrs = parse_attrs(data[20:])
    for t, v in attrs:
        if t == A_MSGAUTH:
            zeroed = data[:20].replace(data[4:20], req_auth) + b"".join(
                _attr(tt, b"\0" * 16 if tt == A_MSGAUTH else vv) for tt, vv in attrs)
            if not hmac.compare_digest(hmac.new(secret, zeroed, hashlib.md5).digest(), v):
                raise ValueError("bad Message-Authenticator")
    return code, attrs


def authenticate(host, port, secret, user, password, calling="", nas_ip="0.0.0.0", timeout=1.5, retries=1):
    """-> dict(accepted, code, tag, avpairs). Raises OSError if the server never answers, ValueError on a bad reply."""
    pkt, ident, auth = build_request(user, password, secret, calling, nas_ip)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        last = None
        for _ in range(retries + 1):
            s.sendto(pkt, (host, port))
            try:
                while True:
                    data, _ = s.recvfrom(4096)
                    if len(data) >= 4 and data[1] == ident:
                        code, attrs = check_response(data, auth, secret)
                        pairs = cisco_avpairs(attrs)
                        return {"accepted": code == ACCESS_ACCEPT, "code": code, "avpairs": pairs, "tag": sgt_from_avpairs(pairs)}
            except socket.timeout as e:
                last = e
        raise last or socket.timeout()
    finally:
        s.close()
