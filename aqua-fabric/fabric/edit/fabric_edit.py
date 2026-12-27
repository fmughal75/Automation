#!/usr/bin/env python3
"""Edits the lab's source files (AVD inventory, ANTA, gnmic, containerlab topology) and nothing else.
It never talks to a switch. Runs in the lab-fabric-edit image with the lab folders mounted under /lab.
Every command prints one JSON object. Exit code 0 = done, 1 = refused, and then no file was written."""
import argparse, copy, glob, io, ipaddress, json, os, re, sys

from ruamel.yaml import YAML

ROOT = os.environ.get("LAB_ROOT", "/lab")
INV = f"{ROOT}/avd/inventory/inventory.yml"
GV = f"{ROOT}/avd/inventory/group_vars"
ANTA = f"{ROOT}/avd/anta/inventory.yml"
GNMI = f"{ROOT}/gnmic/gnmic.yml"
TOPO = f"{ROOT}/clab/topology.clab.yml"
ROUTES = f"{ROOT}/clab/aqua-routes.txt"
RESERVED = "10.250.0.0/16,10.251.0.0/16,10.255.0.0/16,10.20.0.0/16,172.20.20.0/24,172.31.0.0/16,192.168.86.0/24"
MARK = "aqua-fabric"
NAME = re.compile(r"^[a-z][a-z0-9-]{1,20}$")


class Refuse(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Refuse(msg)


class Files:
    """Loads YAML once, writes only what changed, and only at the very end."""

    def __init__(self):
        self.d, self.dirty, self.extra = {}, [], {}

    def get(self, path):
        if path not in self.d:
            need(os.path.exists(path), f"file not found: {path}")
            text = open(path).read()
            y = YAML()
            y.preserve_quotes = True
            y.width = 4096
            y.explicit_start = text.lstrip().startswith("---") or "\n---" in text[:400]
            m = re.search(r"^( *)[\w\"'-][^\n]*:[ \t]*(?:#[^\n]*)?\n( *)- ", text, re.M)      # does this file indent its lists?
            off = max(0, len(m.group(2)) - len(m.group(1))) if m else 2
            y.indent(mapping=2, sequence=off + 2, offset=off)
            self.d[path] = (y, y.load(text))
        return self.d[path][1]

    def touch(self, path):
        if path not in self.dirty:
            self.dirty.append(path)

    def save(self):
        out = {}
        for p in self.dirty:
            y, data = self.d[p]
            b = io.StringIO()
            y.dump(data, b)
            out[p] = b.getvalue()
        out.update({p: "".join(l + "\n" for l in ls) for p, ls in self.extra.items() if ls or os.path.exists(p)})
        for p, t in out.items():
            with open(p, "w") as f:          # same inode, because some of these are bind-mounted into containers
                f.write(t)
        return [p.replace(ROOT + "/", "") for p in self.dirty]


F = Files()


def group_files():
    return sorted(glob.glob(f"{GV}/*.yml") + glob.glob(f"{GV}/*/*.yml"))


# ---------------------------------------------------------------- lookups
def inv_groups(node, trail=()):
    """yield (group name, group dict) for every group in the Ansible inventory"""
    for name, g in (node or {}).items():
        if isinstance(g, dict):
            yield name, g
            yield from inv_groups(g.get("children"), trail + (name,))


def inv_hosts_of(host):
    for name, g in inv_groups(F.get(INV)):
        if isinstance(g.get("hosts"), dict) and host in g["hosts"]:
            yield name, g["hosts"]


def leaf_entry(host):
    """-> (file, list that holds it, index, node dict, group dict or None)"""
    for p in group_files():
        d = F.get(p)
        if not isinstance(d, dict):
            continue
        for key in ("l3leaf", "l2leaf", "leaf"):
            k = d.get(key)
            if not isinstance(k, dict):
                continue
            for i, n in enumerate(k.get("nodes") or []):
                if n.get("name") == host:
                    return p, k["nodes"], i, n, None
            for i, g in enumerate(k.get("node_groups") or []):
                for n in g.get("nodes") or []:
                    if n.get("name") == host:
                        return p, k["node_groups"], i, n, g
    return None


def all_leaves():
    out = []
    for p in group_files():
        d = F.get(p)
        k = d.get("l3leaf") if isinstance(d, dict) else None
        if isinstance(k, dict):
            out += list(k.get("nodes") or [])
            for g in k.get("node_groups") or []:
                out += list(g.get("nodes") or [])
    return out


def tenants():
    for p in group_files():
        d = F.get(p)
        if isinstance(d, dict) and isinstance(d.get("tenants"), list):
            return p, d["tenants"]
    raise Refuse("no 'tenants:' list found in group_vars")


def num(name):
    m = re.search(r"(\d+)$", name)
    need(m, f"{name} must end in a number, like leaf3")
    return int(m.group(1))


def shift_ip(s, delta):
    ip, _, pl = str(s).partition("/")
    return str(ipaddress.ip_address(ip) + delta) + (f"/{pl}" if pl else "")


def clone(o):
    c = copy.deepcopy(o)
    return c


# ---------------------------------------------------------------- switch
def switch_add(a):
    need(NAME.match(a.name), "bad switch name")
    need(not leaf_entry(a.name), f"{a.name} is already in the AVD inventory")
    src = leaf_entry(a.like)
    need(src, f"{a.like} not found under l3leaf in group_vars")
    path, lst, idx, node, grp = src
    delta = num(a.name) - num(a.like)
    need(delta != 0, "the new switch needs a new number")
    used = {int(n["id"]) for n in all_leaves()}
    new_id = int(node["id"]) + delta
    need(new_id not in used, f"id {new_id} is already used by another leaf")
    asn = (grp or {}).get("bgp_as", node.get("bgp_as"))
    need(asn is not None and str(asn).isdigit(), f"{a.like} has no plain bgp_as, add the switch by hand")
    new_as = int(asn) + delta
    ups = node.get("uplink_switch_interfaces")
    need(ups, f"{a.like} has no uplink_switch_interfaces, add the switch by hand")

    def fix(n):
        n["name"], n["id"] = a.name, new_id
        if "mgmt_ip" in n:
            n["mgmt_ip"] = shift_ip(n["mgmt_ip"], delta)
        for i in range(len(n["uplink_switch_interfaces"])):
            n["uplink_switch_interfaces"][i] = f"Ethernet{a.spine_port}"
        if "bgp_as" in n:
            n["bgp_as"] = type(asn)(new_as)
        return n

    ports = {str(x) for n in all_leaves() for x in (n.get("uplink_switch_interfaces") or [])}
    need(f"Ethernet{a.spine_port}" not in ports, f"spine port Ethernet{a.spine_port} is already used in the AVD data")
    if grp is None:
        lst.append(fix(clone(node)))
    else:
        need(len(grp["nodes"]) == 1, f"{a.like} is in a group of {len(grp['nodes'])} (MLAG pair). Pick a single leaf to copy")
        g = clone(grp)
        old = str(g.get("group"))
        g["group"] = re.sub(r"(\d+)$", str(num(a.name)), old) if re.search(r"\d+$", old) else a.name.upper()
        need(all(x.get("group") != g["group"] for x in lst), f"node group {g['group']} exists already")
        if "bgp_as" in g:
            g["bgp_as"] = type(asn)(new_as)
        fix(g["nodes"][0])
        lst.append(g)
    F.touch(path)

    # Ansible inventory
    hits = list(inv_hosts_of(a.like))
    need(hits, f"{a.like} not found in inventory.yml")
    mgmt = None
    for _, hosts in hits:
        h = clone(hosts[a.like])
        if isinstance(h, dict) and "ansible_host" in h:
            h["ansible_host"] = shift_ip(h["ansible_host"], delta)
            mgmt = str(h["ansible_host"])
        hosts[a.name] = h
    F.touch(INV)
    mgmt = mgmt or str(node.get("mgmt_ip", "")).split("/")[0] and shift_ip(str(node["mgmt_ip"]).split("/")[0], delta)
    need(mgmt, "could not work out the management address")

    # ANTA inventory
    d = F.get(ANTA)
    hs = (d.get("anta_inventory") or {}).get("hosts") or []
    ref = next((h for h in hs if h.get("name") == a.like or str(h.get("host")) == shift_ip(mgmt, -delta)), None)
    if ref is not None:
        h = clone(ref)
        h["host"] = mgmt
        if "name" in h:
            h["name"] = a.name
        hs.append(h)
        F.touch(ANTA)

    # telemetry
    if os.path.exists(GNMI):
        t = F.get(GNMI).get("targets") or {}
        for k in list(t):
            if str(k).startswith(shift_ip(mgmt, -delta) + ":"):
                nk = f"{mgmt}:{str(k).split(':')[1]}"
                v = clone(t[k])
                if isinstance(v, dict) and "name" in v:
                    v["name"] = a.name
                t[nk] = v
                F.touch(GNMI)

    # containerlab topology: the switch, its two cables to the patch panel, and an optional test host
    topo = F.get(TOPO)
    nodes, links = topo["topology"]["nodes"], topo["topology"]["links"]
    need(a.panel in nodes, f"the patch panel {a.panel} is not in the topology yet. Run ./ztp.sh prep first")
    need(a.name not in nodes, f"{a.name} is already in the topology")
    n = json.loads(json.dumps(nodes[a.like]))
    n.pop("startup-config", None)             # it must start without a fabric config, that is the point
    need("mgmt-ipv4" in n, f"{a.like} has no mgmt-ipv4 in the topology")
    n["mgmt-ipv4"] = mgmt
    n["binds"] = list(n.get("binds") or []) + [
        f"{a.data}/switch/{a.name}/ceos-config:/mnt/flash/ceos-config:ro",
        f"{a.data}/switch/common:/opt/aqua-ztp:ro"]
    n["exec"] = list(n.get("exec") or []) + [
        "bash -c 'nohup python3 /opt/aqua-ztp/ztp_agent.py >/var/log/aqua-ztp.log 2>&1 &'"]
    n["labels"] = dict(n.get("labels") or {}, **{MARK: "ztp"})
    nodes[a.name] = n
    bay = a.bay
    links.append({"endpoints": [f"{a.name}:eth1", f"{a.panel}:eth{10 * bay + 1}"]})
    links.append({"endpoints": [f"{a.name}:eth2", f"{a.panel}:eth{10 * bay + 2}"]})
    host = None
    if a.host_like:
        host = re.sub(r"\d+$", str(num(a.name)), a.host_like)
        need(a.host_like in nodes, f"{a.host_like} is not in the topology")
        need(host not in nodes, f"{host} is already in the topology")
        hd = num(host) - num(a.host_like)
        old_ip = a.host_ip
        new_ip = shift_ip(old_ip, hd)
        txt = json.dumps(nodes[a.host_like])
        need(old_ip in txt, f"{a.host_like} doesn't use {old_ip} in the topology")
        h = json.loads(re.sub(re.escape(old_ip) + r"(?!\d)", new_ip, txt))
        if "mgmt-ipv4" in h:
            h["mgmt-ipv4"] = shift_ip(h["mgmt-ipv4"], hd)
        h["labels"] = dict(h.get("labels") or {}, **{MARK: "ztp"})
        nodes[host] = h
        links.append({"endpoints": [f"{a.name}:eth{a.host_port}", f"{host}:eth1"]})
        # the switch port for that host
        for p in group_files():
            s = F.get(p)
            if isinstance(s, dict) and isinstance(s.get("servers"), list):
                ref = next((x for x in s["servers"] if x.get("name") == a.host_like), None)
                if ref is not None:
                    e = json.loads(json.dumps(ref).replace(f'"{a.like}"', f'"{a.name}"'))
                    e["name"] = host
                    s["servers"].append(e)
                    F.touch(p)
                    break
        else:
            raise Refuse(f"{a.host_like} not found under servers: in group_vars")
    F.touch(TOPO)
    return {"name": a.name, "id": new_id, "bgp_as": new_as, "mgmt_ip": mgmt, "host": host}


def switch_del(a):
    need(NAME.match(a.name), "bad switch name")
    topo = F.get(TOPO)
    nodes, links = topo["topology"]["nodes"], topo["topology"]["links"]
    n = nodes.get(a.name)
    need(n is not None, f"{a.name} is not in the topology")
    need((n.get("labels") or {}).get(MARK) == "ztp", f"{a.name} was not added by ZTP, so this script won't remove it")
    gone = {a.name}
    for l in links:                            # test hosts that hang off this switch and were added with it
        ends = [str(e).split(":")[0] for e in l["endpoints"]]
        if a.name in ends:
            for e in ends:
                if (nodes.get(e) or {}).get("labels", {}).get(MARK) == "ztp":
                    gone.add(e)
    for i in reversed(range(len(links))):
        if gone & {str(e).split(":")[0] for e in links[i]["endpoints"]}:
            del links[i]
    for g in gone:
        del nodes[g]
    F.touch(TOPO)
    e = leaf_entry(a.name)
    mgmt = str(n.get("mgmt-ipv4"))
    if e:
        del e[1][e[2]]
        F.touch(e[0])
    for _, hosts in list(inv_hosts_of(a.name)):
        del hosts[a.name]
        F.touch(INV)
    hs = (F.get(ANTA).get("anta_inventory") or {}).get("hosts") or []
    for i in reversed(range(len(hs))):
        if hs[i].get("name") == a.name or str(hs[i].get("host")) == mgmt:
            del hs[i]
            F.touch(ANTA)
    if os.path.exists(GNMI):
        t = F.get(GNMI).get("targets") or {}
        for k in list(t):
            if str(k).startswith(mgmt + ":"):
                del t[k]
                F.touch(GNMI)
    for p in group_files():
        s = F.get(p)
        if isinstance(s, dict) and isinstance(s.get("servers"), list):
            for i in reversed(range(len(s["servers"]))):
                if s["servers"][i].get("name") in gone:
                    del s["servers"][i]
                    F.touch(p)
    return {"name": a.name, "removed": sorted(gone), "mgmt_ip": mgmt}


# ---------------------------------------------------------------- patch panel
def panel_add(a):
    topo = F.get(TOPO)
    nodes, links = topo["topology"]["nodes"], topo["topology"]["links"]
    if a.name not in nodes:
        nodes[a.name] = {"kind": "linux", "image": a.image, "mgmt-ipv4": a.mgmt_ip,
                         "binds": [f"{a.data}/switch/common/patch.sh:/opt/patch.sh:ro"],
                         "exec": ["sh /opt/patch.sh"], "labels": {MARK: "panel"}}
        F.touch(TOPO)
    have = {str(e) for l in links for e in l["endpoints"]}
    side = a.spines.split(",").index(a.spine)
    added = []
    for bay in range(1, a.bays + 1):
        port = a.first_port + bay - 1
        end = f"{a.spine}:eth{port}"
        pend = f"{a.name}:eth{2 * bay - 1 + side}"
        if end in have and pend in have:
            continue
        need(end not in have, f"{end} is already cabled to something else")
        links.append({"endpoints": [end, pend]})
        added.append(end)
        F.touch(TOPO)
    return {"added": added}


def panel_del(a):
    topo = F.get(TOPO)
    nodes, links = topo["topology"]["nodes"], topo["topology"]["links"]
    left = [n for n, v in nodes.items() if (v.get("labels") or {}).get(MARK) == "ztp"]
    need(not left, "remove these switches first: " + ", ".join(left))
    for i in reversed(range(len(links))):
        ends = [str(e).split(":")[0] for e in links[i]["endpoints"]]
        if a.name in ends and (a.spine is None or a.spine in ends):
            del links[i]
            F.touch(TOPO)
    if a.spine is None and a.name in nodes:
        del nodes[a.name]
        F.touch(TOPO)
    return {"ok": True}


# ---------------------------------------------------------------- VLANs and subnets
def find_vrf(name):
    p, ts = tenants()
    for t in ts:
        for v in t.get("vrfs") or []:
            if v.get("name") == name:
                return p, t, v
    raise Refuse(f"VRF {name} not found")


def vlans():
    out = []
    _, ts = tenants()
    for t in ts:
        for v in t.get("vrfs") or []:
            for s in v.get("svis") or []:
                out.append({"id": int(s["id"]), "name": s.get("name"), "vrf": v["name"], "tenant": t["name"],
                            "gateway": s.get("ip_address_virtual"), "more_gateways": [str(x) for x in s.get("ip_address_virtual_secondaries") or []], "tags": list(s.get("tags") or []),
                            "enabled": s.get("enabled", True)})
        for l in t.get("l2vlans") or []:
            out.append({"id": int(l["id"]), "name": l.get("name"), "vrf": None, "tenant": t["name"], "gateway": None, "more_gateways": [],
                        "tags": list(l.get("tags") or []), "enabled": True})
    return out


def check_gateway(gw, reserved):
    need("/" in gw, "the gateway needs a prefix length, like 10.10.20.1/24")
    g = ipaddress.ip_interface(gw)
    need(g.version == 4 and g.ip.is_private, "use a private IPv4 subnet")
    need(g.network.prefixlen <= 30, "the subnet is too small")
    need(g.ip not in (g.network.network_address, g.network.broadcast_address), f"{g.ip} is not a host address")
    for v in vlans():
        for x in ([v["gateway"]] if v["gateway"] else []) + v["more_gateways"]:
            o = ipaddress.ip_interface(str(x)).network
            need(not g.network.overlaps(o), f"{g.network} overlaps {o} on VLAN {v['id']}")
    pools = [str(v) for p in group_files() if isinstance(F.get(p), dict) for k in F.get(p).values() if isinstance(k, dict)
             for part in [k.get("defaults")] + list(k.get("nodes") or []) if isinstance(part, dict)
             for q, v in part.items() if q.endswith("_ipv4_pool") and isinstance(v, str) and "/" in v]
    for o in [ipaddress.ip_network(x) for x in reserved.split(",") + pools if x]:
        need(not g.network.overlaps(o), f"{g.network} overlaps {o}, which the lab uses itself")
    return g


ROUTE = re.compile(r"^(.*\bip route (?:add|replace) )(\S+)( via .*)$")


def back_routes(net, add):
    """The firewall needs a route back to every subnet. Copies the one it has for a subnet of the fabric.
    Kept in a file of its own: a new exec line in the topology would make containerlab rebuild the firewall."""
    known = {str(ipaddress.ip_interface(str(x)).network) for v in vlans() for x in ([v["gateway"]] if v["gateway"] else []) + v["more_gateways"]}
    lines = F.extra.setdefault(ROUTES, [l for l in (open(ROUTES).read().splitlines() if os.path.exists(ROUTES) else []) if l.strip()])
    run = []
    if not add:
        for l in [l for l in lines if (ROUTE.match(l.partition(" ")[2]) or [0, 0, ""])[2] == str(net)]:
            lines.remove(l)
            n, _, c = l.partition(" ")
            run.append({"node": n, "cmd": c.replace("ip route replace ", "ip route del ", 1)})
        return run
    for name, n in F.get(TOPO)["topology"]["nodes"].items():
        for m in filter(None, (ROUTE.match(str(l)) for l in (n or {}).get("exec") or [])):
            if "/" in m.group(2) and net.subnet_of(ipaddress.ip_network(m.group(2), strict=False)):
                break                                        # it has a route that covers this subnet already
            if "/" in m.group(2) and any(ipaddress.ip_network(k).subnet_of(ipaddress.ip_network(m.group(2), strict=False)) for k in known - {str(net)}):
                c = re.sub(r"\bip route add\b", "ip route replace", m.group(1)) + str(net) + m.group(3)
                if f"{name} {c}" not in lines:
                    lines.append(f"{name} {c}")
                    run.append({"node": name, "cmd": c})
                break
    return run


def vlan_add(a):
    need(2 <= a.id <= 4000, "VLAN id must be 2 to 4000")
    need(re.match(r"^[A-Za-z0-9_-]{1,32}$", a.name), "VLAN name: letters, digits, - and _ only, 32 at most")
    have = vlans()
    need(all(v["id"] != a.id for v in have), f"VLAN {a.id} exists already")
    need(all(v["name"] != a.name for v in have), f"VLAN name {a.name} exists already")
    if a.gateway:
        g = check_gateway(a.gateway, a.reserved)
        p, _, v = find_vrf(a.vrf)
        svis = v.setdefault("svis", [])
        ref = svis[0] if svis else {}
        e = {"id": a.id, "name": a.name}
        if ref.get("tags"):
            e["tags"] = list(ref["tags"])
        if ref.get("profile"):
            e["profile"] = ref["profile"]
        e["enabled"] = True
        e["ip_address_virtual"] = str(g)
        svis.insert(max(0, len(svis) - 1), e)            # before the last one, so a comment that follows the list stays where it is
    else:
        p, ts = tenants()
        t = next((t for t in ts for v in (t.get("vrfs") or []) if v.get("name") == a.vrf), ts[0])
        e = {"id": a.id, "name": a.name}
        ref = next((s for v in (t.get("vrfs") or []) for s in (v.get("svis") or []) if s.get("tags")), None)
        if ref:
            e["tags"] = list(ref["tags"])
        t.setdefault("l2vlans", []).append(e)
    F.touch(p)
    return {"vlan": a.id, "name": a.name, "gateway": a.gateway or None, "routes": back_routes(g.network, True) if a.gateway else []}


def subnet_add(a):
    v = next((v for v in vlans() if v["id"] == a.id), None)
    need(v, f"VLAN {a.id} doesn't exist. Add the VLAN with this gateway instead")
    g = check_gateway(a.gateway, a.reserved)
    if v["gateway"]:                                     # one more subnet on a VLAN that has one
        for t in tenants()[1]:
            for r in t.get("vrfs") or []:
                for s in r.get("svis") or []:
                    if int(s["id"]) == a.id:
                        s.setdefault("ip_address_virtual_secondaries", []).append(str(g))
        F.touch(tenants()[0])
        return {"vlan": a.id, "subnet": str(g.network), "second": True, "routes": back_routes(g.network, True)}
    vlan_del(argparse.Namespace(id=a.id, moving=True))   # a VLAN without a gateway gets one: it moves from l2vlans to the VRF
    return vlan_add(argparse.Namespace(id=a.id, name=v["name"], vrf=a.vrf, gateway=a.gateway, reserved=a.reserved))


def subnet_del(a):
    v = next((v for v in vlans() if v["id"] == a.id), None)
    need(v, f"VLAN {a.id} doesn't exist")
    net = ipaddress.ip_network(a.subnet, strict=False)
    p = tenants()[0]
    if any(ipaddress.ip_interface(x).network == net for x in v["more_gateways"]):
        routes = back_routes(net, False)
        for t in tenants()[1]:
            for r in t.get("vrfs") or []:
                for s in r.get("svis") or []:
                    if int(s["id"]) == a.id:
                        l = s["ip_address_virtual_secondaries"]
                        for i in reversed(range(len(l))):
                            if ipaddress.ip_interface(str(l[i])).network == net:
                                del l[i]
                        if not l:
                            del s["ip_address_virtual_secondaries"]
        F.touch(p)
        return {"vlan": a.id, "removed": str(net), "routes": routes}
    need(v["gateway"] and ipaddress.ip_interface(str(v["gateway"])).network == net, f"VLAN {a.id} has no subnet {net}")
    raise Refuse(f"{net} is the main subnet of VLAN {a.id}. Remove the VLAN instead")


PORT = re.compile(r"^Ethernet([1-9][0-9]?)$")


def busy_ports(sw):
    """ports of this leaf that something in the source files uses, with what uses them"""
    out = {}
    for p in group_files():
        s = F.get(p)
        if not isinstance(s, dict):
            continue
        for srv in s.get("servers") or []:
            for ad in srv.get("adapters") or []:
                for swi, port in zip(ad.get("switches") or [], ad.get("switch_ports") or []):
                    if swi == sw:
                        out[str(port)] = str(srv["name"])
        for t in s.get("tenants") or []:
            for v in t.get("vrfs") or []:
                for i in v.get("l3_interfaces") or []:
                    for n, port in zip(i.get("nodes") or [], i.get("interfaces") or []):
                        if n == sw:
                            out[str(port)] = "routed link"
    for l in F.get(TOPO)["topology"].get("links") or []:
        for i, e in enumerate(l.get("endpoints") or []):
            n, _, port = str(e).partition(":")
            if n == sw and re.match(r"^eth\d+$", port):
                out.setdefault("Ethernet" + port[3:], "cabled to " + str(l["endpoints"][1 - i]))
    return out


def port_set(a):
    need(PORT.match(a.port), "the port is written like Ethernet5")
    need(NAME.match(a.name), "name: small letters, digits and -, 2 to 21 characters")
    need(any(n["name"] == a.switch for n in all_leaves()), f"{a.switch} is not a leaf of this fabric")
    need(any(v["id"] == a.id for v in vlans()), f"VLAN {a.id} doesn't exist")
    b = busy_ports(a.switch)
    need(a.port not in b, f"{a.switch} {a.port} is in use: {b.get(a.port)}")
    p = next((p for p in group_files() if isinstance(F.get(p), dict) and F.get(p).get("servers")), None)
    need(p, "no file with a servers list found")
    sv = F.get(p)["servers"]
    need(all(s["name"] != a.name for s in sv), f"the name {a.name} is taken")
    sv.append({"name": a.name, "adapters": [{"endpoint_ports": ["eth1"], "switch_ports": [a.port], "switches": [a.switch], "vlans": str(a.id), "mode": "access"}]})
    F.touch(p)
    return {"port": f"{a.switch} {a.port}", "vlan": a.id, "name": a.name}


def port_clear(a):
    topo = F.get(TOPO)["topology"]["nodes"]
    need(a.name not in topo, f"{a.name} is a running lab host, so its port stays")
    for p in group_files():
        s = F.get(p)
        sv = s.get("servers") if isinstance(s, dict) else None
        for i, x in enumerate(sv or []):
            if x["name"] == a.name:
                del sv[i]
                F.touch(p)
                return {"name": a.name, "removed": True}
    raise Refuse(f"no port with the name {a.name}")


def port_users(vid):
    """hosts whose switch port carries this VLAN"""
    out = []
    for p in group_files():
        s = F.get(p)
        for srv in (s.get("servers") or []) if isinstance(s, dict) else []:
            for ad in srv.get("adapters") or []:
                v = str(ad.get("vlans", ""))
                ids = set()
                for part in filter(None, re.split(r"[,\s]+", v)):
                    lo, _, hi = part.partition("-")
                    if lo.isdigit():
                        ids |= set(range(int(lo), int(hi or lo) + 1))
                if vid in ids or str(ad.get("native_vlan", "")) == str(vid):
                    out.append(srv.get("name"))
    return out


def vlan_del(a):
    need(any(v["id"] == a.id for v in vlans()), f"VLAN {a.id} doesn't exist")
    u = port_users(a.id)
    v = next(v for v in vlans() if v["id"] == a.id)
    need(not u or getattr(a, "moving", False), f"VLAN {a.id} is still used by {', '.join(map(str, u))}. Move those ports first")
    routes = [r for x in ([v["gateway"]] if v["gateway"] else []) + v["more_gateways"] for r in back_routes(ipaddress.ip_interface(str(x)).network, False)]
    p, ts = tenants()
    for t in ts:
        for holder, key in [(v, "svis") for v in (t.get("vrfs") or [])] + [(t, "l2vlans")]:
            l = holder.get(key) or []
            for i in reversed(range(len(l))):
                if int(l[i]["id"]) == a.id:
                    del l[i]
                    if not l:
                        del holder[key]
    F.touch(p)
    return {"vlan": a.id, "removed": True, "routes": routes}


def show(a):
    topo = F.get(TOPO)["topology"]["nodes"]
    sw = []
    for n in all_leaves():
        t = topo.get(n["name"]) or {}
        sw.append({"name": n["name"], "id": int(n["id"]), "mgmt_ip": str(t.get("mgmt-ipv4", "")),
                   "ztp": (t.get("labels") or {}).get(MARK) == "ztp",
                   "spine_ports": sorted({str(x) for x in n.get("uplink_switch_interfaces") or []})})
    vr = sorted({v["name"] for t in tenants()[1] for v in (t.get("vrfs") or [])})
    vl = vlans()
    for v in vl:
        v["used_by"] = port_users(v["id"])
    ports = [{"name": str(x["name"]), "switch": str(w), "port": str(q), "vlan": str(ad.get("vlans", "")), "fixed": x["name"] in topo}
             for p in group_files() if isinstance(F.get(p), dict) for x in F.get(p).get("servers") or []
             for ad in x.get("adapters") or [] for w, q in zip(ad.get("switches") or [], ad.get("switch_ports") or [])]
    for w in sw:
        w["busy"] = busy_ports(w["name"])
    return {"switches": sw, "vlans": vl, "vrfs": vr, "ports": ports,
            "panel": [n for n, v in topo.items() if (v.get("labels") or {}).get(MARK) == "panel"]}


def neighbours(a):
    """linux nodes cabled to this node, with their start commands: a new cable has lost its address"""
    t = F.get(TOPO)["topology"]
    n = {str(e).partition(":")[0] for l in t.get("links") or [] for e in l.get("endpoints") or [] if a.name in [str(x).partition(":")[0] for x in l["endpoints"]]} | {a.name}
    return {"nodes": [{"node": x, "exec": [str(c) for c in t["nodes"][x].get("exec") or []]} for x in sorted(n)
                      if (t["nodes"].get(x) or {}).get("kind") == "linux" and (t["nodes"][x].get("labels") or {}).get(MARK) != "panel"]}


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("switch-add"); p.set_defaults(f=switch_add)
    p.add_argument("name"); p.add_argument("--like", default="leaf2"); p.add_argument("--spine-port", type=int, required=True)
    p.add_argument("--bay", type=int, required=True); p.add_argument("--panel", default="patch1"); p.add_argument("--data", required=True)
    p.add_argument("--host-like"); p.add_argument("--host-ip", default="10.10.10.12"); p.add_argument("--host-port", type=int, default=3)
    p = sp.add_parser("switch-del"); p.set_defaults(f=switch_del); p.add_argument("name")
    p = sp.add_parser("panel-add"); p.set_defaults(f=panel_add)
    p.add_argument("--name", default="patch1"); p.add_argument("--image", required=True); p.add_argument("--mgmt-ip", required=True)
    p.add_argument("--data", required=True); p.add_argument("--spine", required=True); p.add_argument("--spines", required=True)
    p.add_argument("--bays", type=int, default=2); p.add_argument("--first-port", type=int, default=3)
    p = sp.add_parser("panel-del"); p.set_defaults(f=panel_del); p.add_argument("--name", default="patch1"); p.add_argument("--spine")
    p = sp.add_parser("vlan-add"); p.set_defaults(f=vlan_add)
    p.add_argument("id", type=int); p.add_argument("name"); p.add_argument("--vrf", default="PROD"); p.add_argument("--gateway")
    p.add_argument("--reserved", default=RESERVED)
    p = sp.add_parser("vlan-del"); p.set_defaults(f=vlan_del); p.add_argument("id", type=int)
    p = sp.add_parser("subnet-add"); p.set_defaults(f=subnet_add)
    p.add_argument("id", type=int); p.add_argument("gateway"); p.add_argument("--vrf", default="PROD"); p.add_argument("--reserved", default=RESERVED)
    p = sp.add_parser("subnet-del"); p.set_defaults(f=subnet_del); p.add_argument("id", type=int); p.add_argument("subnet")
    p = sp.add_parser("port-set"); p.set_defaults(f=port_set)
    p.add_argument("switch"); p.add_argument("port"); p.add_argument("id", type=int); p.add_argument("name")
    p = sp.add_parser("port-clear"); p.set_defaults(f=port_clear); p.add_argument("name")
    p = sp.add_parser("neighbours"); p.set_defaults(f=neighbours); p.add_argument("name")
    p = sp.add_parser("show"); p.set_defaults(f=show)
    a = ap.parse_args()
    try:
        r = a.f(a)
        r["files"] = F.save()
        r["ok"] = True
        print(json.dumps(r))
    except Refuse as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        sys.exit(1)
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        print(json.dumps({"ok": False, "error": f"the lab files don't look the way this script expects ({type(e).__name__}: {e}). Nothing was changed"}))
        sys.exit(1)


if __name__ == "__main__":
    main()
