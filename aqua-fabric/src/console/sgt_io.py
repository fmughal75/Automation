"""Read and rewrite the editable parts of sgt.yml (enabled, tags, matrix, default) without a YAML library.
Everything else in the file (radius settings, comments) is left exactly as it is."""
import re


class SgtError(Exception):
    pass


def _flow(s):
    out = {}
    for kv in s.strip().strip("{}").split(","):
        if ":" in kv:
            k, v = kv.split(":", 1)
            out[k.strip()] = v.strip().strip("'\"")
    return out


def parse(text):
    d = {"enabled": False, "tags": {}, "matrix": [], "default": "deny"}
    in_matrix = False
    for line in text.splitlines():
        if re.match(r"^matrix:", line):
            in_matrix = True
            continue
        m = re.match(r"^\s+-\s*(\{.*\})\s*(#.*)?$", line)
        if in_matrix and m:
            r = _flow(m.group(1))
            d["matrix"].append({"src": r.get("src", "any"), "dst": r.get("dst", "any"), "action": r.get("action", "deny")})
            continue
        if line.strip() and not line.startswith(" "):
            in_matrix = False
        m = re.match(r"^enabled:\s*(\w+)", line)
        if m:
            d["enabled"] = m.group(1).lower() == "true"
        m = re.match(r"^tags:\s*(\{.*\})", line)
        if m:
            d["tags"] = {int(k): v for k, v in _flow(m.group(1)).items() if k.isdigit()}
        m = re.match(r"^default:\s*(\w+)", line)
        if m:
            d["default"] = m.group(1).lower()
    return d


def _clean_ref(v, what):
    v = str(v).strip().lower()
    if v in ("any", "*", "unknown"):
        return "any" if v == "*" else v
    if not v.isdigit() or not (1 <= int(v) <= 65535):
        raise SgtError("%s must be a tag number (1 to 65535), any or unknown, not '%s'" % (what, v))
    return str(int(v))


def check(enabled, tags, matrix, default):
    t = {}
    for k, v in tags.items():
        k = int(k)
        if not 1 <= k <= 65535:
            raise SgtError("tag number %s is out of range" % k)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", str(v)):
            raise SgtError("tag name '%s' can only use letters, digits, dash and underscore (max 16)" % v)
        t[k] = str(v)
    m = []
    for i, r in enumerate(matrix, 1):
        act = str(r.get("action", "")).lower()
        if act not in ("allow", "deny"):
            raise SgtError("matrix line %d: action must be allow or deny" % i)
        m.append({"src": _clean_ref(r.get("src", "any"), "matrix line %d source" % i),
                  "dst": _clean_ref(r.get("dst", "any"), "matrix line %d destination" % i), "action": act})
    if str(default).lower() not in ("allow", "deny"):
        raise SgtError("default must be allow or deny")
    return bool(enabled), t, m, str(default).lower()


def apply(text, enabled, tags, matrix, default):
    enabled, tags, matrix, default = check(enabled, tags, matrix, default)
    lines = text.splitlines()
    out, i, seen = [], 0, set()
    tagtxt = "{ " + ", ".join("%d: %s" % (k, v) for k, v in sorted(tags.items())) + " }"
    mtxt = ["  - { src: %s, dst: %s, action: %s }" % (r["src"], r["dst"], r["action"]) for r in matrix]
    while i < len(lines):
        ln = lines[i]
        if re.match(r"^enabled:", ln):
            out.append("enabled: %s" % ("true" if enabled else "false")); seen.add("enabled")
        elif re.match(r"^tags:", ln):
            out.append("tags: " + tagtxt); seen.add("tags")
        elif re.match(r"^default:", ln):
            out.append("default: " + default); seen.add("default")
        elif re.match(r"^matrix:", ln):
            out.append("matrix:"); out += mtxt; seen.add("matrix")
            while i + 1 < len(lines) and re.match(r"^\s+-\s*\{", lines[i + 1]):
                i += 1
        else:
            out.append(ln)
        i += 1
    for k in ("enabled", "tags", "matrix", "default"):
        if k not in seen:
            raise SgtError("sgt.yml has no '%s:' line, so it was not changed" % k)
    return "\n".join(out) + "\n"
