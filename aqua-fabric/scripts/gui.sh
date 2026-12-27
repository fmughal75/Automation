#!/usr/bin/env bash
# =============================================================================
# gui.sh - live web view of the home lab (topology, node status, quick links)
#
#   ./gui.sh start     write the page, start the status feed and the web server
#   ./gui.sh stop
#   ./gui.sh status
#
# Then open  http://<VM-IP>:8088  in any browser on your network.
# Works with the lab built by lab.sh (container names clab-lab-<node>).
# =============================================================================
set -Eeuo pipefail

SELF="$(readlink -f "$0")"
ORIG_ARGS=("$@")
LAB_HOME="${LAB_HOME:-$HOME/lab}"
GUI_DIR="$LAB_HOME/gui"
PORT="${GUI_PORT:-8088}"

die() { printf 'xx  %s\n' "$*" >&2; exit 1; }

ensure_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is not installed."
  docker info >/dev/null 2>&1 && return 0
  if [ -z "${LAB_REEXEC:-}" ] && getent group docker | grep -qw "$USER"; then
    export LAB_REEXEC=1
    exec sg docker -c "$(printf '%q ' "$SELF" "${ORIG_ARGS[@]}")"
  fi
  die "Cannot talk to Docker."
}

write_files() {
  mkdir -p "$GUI_DIR"

  # ---- status feed: writes status.json every 10 seconds -----------------------
  cat > "$GUI_DIR/status.sh" <<'EOF'
#!/usr/bin/env bash
# usage: status.sh <gui-dir>
OUT="$1/status.json"
while true; do
  nodes=""
  for n in spine1 spine2 leaf1 leaf2 host1 host2 fw1 inet1; do
    c="clab-lab-$n"
    st=$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo missing)
    bgp=""
    case "$n" in
      spine*|leaf*)
        if [ "$st" = running ]; then
          bgp=$(timeout 8 docker exec "$c" FastCli -p 15 -c "show bgp evpn summary | json" 2>/dev/null \
            | jq -r '[(.vrfs.default.peers // {}) | to_entries[] | .value.peerState] | if length==0 then "" else "\(map(select(.=="Established"))|length)/\(length)" end' 2>/dev/null || true)
        fi ;;
    esac
    nodes+=$(jq -nc --arg n "$n" --arg s "$st" --arg b "$bgp" '{($n):{state:$s,bgp:$b}}')$'\n'
  done
  gl=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' gitlab 2>/dev/null || echo missing)
  nb=$(docker ps --filter name=nautobot-nautobot --format '{{.Status}}' 2>/dev/null | head -1)
  case "$nb" in Up*) nb=running ;; "") nb=missing ;; *) nb=starting ;; esac
  gf=$(docker ps --filter name=lab-grafana --format '{{.Status}}' 2>/dev/null | head -1)
  case "$gf" in Up*) gf=running ;; "") gf=missing ;; *) gf=starting ;; esac
  pm=$(docker ps --filter name=lab-prometheus --format '{{.Status}}' 2>/dev/null | head -1)
  case "$pm" in Up*) pm=running ;; "") pm=missing ;; *) pm=starting ;; esac
  printf '%s' "$nodes" | jq -s --arg t "$(date +%H:%M:%S)" --arg gl "$gl" --arg nb "$nb" --arg gf "$gf" --arg pm "$pm" \
    '{updated:$t, nodes:add, services:{gitlab:$gl, nautobot:$nb, grafana:$gf, prometheus:$pm}}' > "$OUT.tmp" 2>/dev/null && mv "$OUT.tmp" "$OUT"
  sleep 10
done
EOF
  chmod +x "$GUI_DIR/status.sh"

  # ---- the page -----------------------------------------------------------------
  cat > "$GUI_DIR/index.html" <<'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Home lab</title>
<style>
  :root{
    --bg:#f6f7f9; --card:#ffffff; --ink:#1c2430; --mute:#5d6877; --line:#c7ced8;
    --sw:#e6f0fb; --sw-b:#3b78c4; --host:#eef0f3; --host-b:#7d8794;
    --fw:#fdecd2; --fw-b:#c9741a; --net:#e3f4ef; --net-b:#2c8f78;
    --ok:#1f9d63; --bad:#d64545; --wait:#d9a21b; --unk:#9aa3af; --accent:#c9741a;
  }
  @media (prefers-color-scheme: dark){
    :root{
      --bg:#14181e; --card:#1c222b; --ink:#e6e9ee; --mute:#93a0b0; --line:#3a4452;
      --sw:#1e3350; --sw-b:#6ea3e6; --host:#262d38; --host-b:#8a95a4;
      --fw:#4a3216; --fw-b:#f0a04b; --net:#173d35; --net-b:#4cc0a3;
      --ok:#3ecf8e; --bad:#ff6b6b; --wait:#f0c44a; --unk:#6d7886; --accent:#f0a04b;
    }
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
  header{display:flex;flex-wrap:wrap;gap:12px;align-items:baseline;justify-content:space-between;padding:16px 22px 4px}
  h1{font-size:20px;margin:0;font-weight:600}
  #feed{color:var(--mute);font-size:13px}
  #feed.off{color:var(--bad)}
  main{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:16px;padding:12px 22px 28px}
  @media (max-width:980px){main{grid-template-columns:1fr}}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .card h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);margin:0 0 10px;font-weight:600}
  #topo{width:100%;height:auto;display:block}
  .node{cursor:pointer}
  .node rect.box{stroke-width:1.5}
  .node:hover rect.box,.node.sel rect.box{stroke-width:3}
  .t-name{font-weight:600;font-size:15px;fill:var(--ink)}
  .t-sub{font-size:11.5px;fill:var(--mute)}
  .t-bgp{font-size:11.5px;fill:var(--ink)}
  .lnk{stroke:var(--line);stroke-width:2;fill:none}
  .lnk.fwl{stroke:var(--accent);stroke-width:2.5}
  .ifl{font-size:10.5px;fill:var(--mute)}
  .zone{fill:none;stroke:var(--line);stroke-dasharray:5 5;stroke-width:1.2}
  .zt{font-size:11px;fill:var(--mute);letter-spacing:.05em}
  .dot{stroke:var(--card);stroke-width:2}
  table{border-collapse:collapse;width:100%}
  td{padding:3px 0;vertical-align:top}
  td:first-child{color:var(--mute);width:92px}
  code{font:12.5px ui-monospace,Menlo,Consolas,monospace;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:2px 6px;overflow-wrap:anywhere}
  .lg{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:-1px}
  .cmd{display:flex;gap:6px;align-items:flex-start;margin:6px 0}
  button{font:inherit;font-size:12px;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:6px;padding:2px 8px;cursor:pointer}
  button:hover{border-color:var(--sw-b)}
  .pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;border:1px solid var(--line)}
  .svc{display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid var(--line)}
  .svc:last-child{border-bottom:0}
  a{color:var(--sw-b)}
  ul{margin:6px 0 0 18px;padding:0}
  li{margin:2px 0}
  .stack{display:grid;gap:16px;align-content:start}
</style>
</head>
<body>
<header>
  <h1>Home lab: EVPN-VXLAN fabric, core firewall, AVD</h1>
  <div id="feed">waiting for status feed...</div>
</header>
<main>
  <section class="card">
    <h2>Topology (click a node)</h2>
    <svg id="topo" viewBox="0 0 860 520" role="img" aria-label="Lab topology: two spines, two leaves, two hosts, a core firewall and an internet node">
      <!-- zones -->
      <rect class="zone" x="150" y="12" width="580" height="318" rx="16"/>
      <text class="zt" x="166" y="30">EVPN-VXLAN FABRIC  (VRF PROD, VLAN 110)</text>

      <!-- links: spine - leaf -->
      <line class="lnk" x1="265" y1="108" x2="265" y2="232"/>
      <line class="lnk" x1="665" y1="108" x2="665" y2="232"/>
      <line class="lnk" x1="300" y1="108" x2="630" y2="232"/>
      <line class="lnk" x1="630" y1="108" x2="300" y2="232"/>
      <text class="ifl" x="271" y="128">Eth1</text>
      <text class="ifl" x="271" y="222">Eth1</text>
      <text class="ifl" x="671" y="128">Eth2</text>
      <text class="ifl" x="671" y="222">Eth2</text>
      <text class="ifl" x="338" y="126">Eth2</text>
      <text class="ifl" x="318" y="214">Eth2</text>
      <text class="ifl" x="572" y="126">Eth1</text>
      <text class="ifl" x="580" y="214">Eth1</text>

      <!-- links: leaf - host / fw -->
      <line class="lnk" x1="230" y1="296" x2="110" y2="420"/>
      <line class="lnk" x1="665" y1="296" x2="735" y2="420"/>
      <line class="lnk fwl" x1="300" y1="296" x2="305" y2="420"/>
      <text class="ifl" x="172" y="352">Eth3</text>
      <text class="ifl" x="707" y="352">Eth3</text>
      <text class="ifl" x="312" y="352" style="fill:var(--accent)">Eth4 (10.255.0.0/31)</text>

      <!-- link: fw - inet -->
      <line class="lnk fwl" x1="390" y1="452" x2="440" y2="452"/>
      <text class="ifl" x="397" y="446" style="fill:var(--accent)">outside</text>
      <text class="ifl" x="415" y="504" text-anchor="middle" style="fill:var(--accent)">198.51.100.0/30</text>

      <!-- nodes -->
      <g class="node" data-n="spine1"><rect class="box" x="190" y="44" width="150" height="64" rx="10" fill="var(--sw)" stroke="var(--sw-b)"/>
        <text class="t-name" x="204" y="68">spine1</text><text class="t-sub" x="204" y="84">cEOS  AS 65001</text><text class="t-bgp" x="204" y="100" data-bgp="spine1"></text>
        <circle class="dot" data-dot="spine1" cx="326" cy="58" r="7" fill="var(--unk)"/></g>
      <g class="node" data-n="spine2"><rect class="box" x="590" y="44" width="150" height="64" rx="10" fill="var(--sw)" stroke="var(--sw-b)"/>
        <text class="t-name" x="604" y="68">spine2</text><text class="t-sub" x="604" y="84">cEOS  AS 65001</text><text class="t-bgp" x="604" y="100" data-bgp="spine2"></text>
        <circle class="dot" data-dot="spine2" cx="726" cy="58" r="7" fill="var(--unk)"/></g>

      <g class="node" data-n="leaf1"><rect class="box" x="190" y="232" width="150" height="64" rx="10" fill="var(--sw)" stroke="var(--sw-b)"/>
        <text class="t-name" x="204" y="256">leaf1</text><text class="t-sub" x="204" y="272">cEOS VTEP  AS 65101</text><text class="t-bgp" x="204" y="288" data-bgp="leaf1"></text>
        <circle class="dot" data-dot="leaf1" cx="326" cy="246" r="7" fill="var(--unk)"/></g>
      <g class="node" data-n="leaf2"><rect class="box" x="590" y="232" width="150" height="64" rx="10" fill="var(--sw)" stroke="var(--sw-b)"/>
        <text class="t-name" x="604" y="256">leaf2</text><text class="t-sub" x="604" y="272">cEOS VTEP  AS 65102</text><text class="t-bgp" x="604" y="288" data-bgp="leaf2"></text>
        <circle class="dot" data-dot="leaf2" cx="726" cy="246" r="7" fill="var(--unk)"/></g>

      <g class="node" data-n="host1"><rect class="box" x="30" y="420" width="160" height="64" rx="10" fill="var(--host)" stroke="var(--host-b)"/>
        <text class="t-name" x="44" y="444">host1</text><text class="t-sub" x="44" y="460">10.10.10.11  VLAN 110</text>
        <circle class="dot" data-dot="host1" cx="176" cy="434" r="7" fill="var(--unk)"/></g>
      <g class="node" data-n="host2"><rect class="box" x="660" y="420" width="160" height="64" rx="10" fill="var(--host)" stroke="var(--host-b)"/>
        <text class="t-name" x="674" y="444">host2</text><text class="t-sub" x="674" y="460">10.10.10.12  VLAN 110</text>
        <circle class="dot" data-dot="host2" cx="806" cy="434" r="7" fill="var(--unk)"/></g>

      <g class="node" data-n="fw1"><rect class="box" x="220" y="420" width="170" height="64" rx="10" fill="var(--fw)" stroke="var(--fw-b)"/>
        <text class="t-name" x="234" y="444">fw1</text><text class="t-sub" x="234" y="460">core firewall (nftables)</text><text class="t-sub" x="234" y="475">10.255.0.1 / 198.51.100.1</text>
        <circle class="dot" data-dot="fw1" cx="376" cy="434" r="7" fill="var(--unk)"/></g>
      <g class="node" data-n="inet1"><rect class="box" x="440" y="420" width="150" height="64" rx="10" fill="var(--net)" stroke="var(--net-b)"/>
        <text class="t-name" x="454" y="444">inet1</text><text class="t-sub" x="454" y="460">"internet"  198.51.100.2</text><text class="t-sub" x="454" y="475">web on 80 and 8080</text>
        <circle class="dot" data-dot="inet1" cx="576" cy="434" r="7" fill="var(--unk)"/></g>
    </svg>
    <div style="display:flex;gap:16px;flex-wrap:wrap;color:var(--mute);font-size:12.5px;margin-top:6px">
      <span><i class="lg" style="background:var(--ok)"></i>running</span>
      <span><i class="lg" style="background:var(--wait)"></i>starting</span>
      <span><i class="lg" style="background:var(--bad)"></i>stopped or missing</span>
      <span>"2/2" under a switch = EVPN BGP peers established</span>
    </div>
  </section>

  <div class="stack">
    <section class="card" id="detail">
      <h2>Node</h2>
      <div id="detail-body">Click a node in the diagram.</div>
    </section>

    <section class="card">
      <h2>Services</h2>
      <div class="svc"><span><a id="l-grafana" href="#" target="_blank" rel="noopener">Grafana telemetry</a> <span style="color:var(--mute)">:3000</span></span><span class="pill" id="s-grafana">?</span></div>
      <div class="svc"><span><a id="l-prometheus" href="#" target="_blank" rel="noopener">Prometheus</a> <span style="color:var(--mute)">:9090</span></span><span class="pill" id="s-prometheus">?</span></div>
      <div class="svc"><span><a id="l-gitlab" href="#" target="_blank" rel="noopener">GitLab</a> <span style="color:var(--mute)">:8929</span></span><span class="pill" id="s-gitlab">?</span></div>
      <div class="svc"><span><a id="l-nautobot" href="#" target="_blank" rel="noopener">Nautobot</a> <span style="color:var(--mute)">:8080</span></span><span class="pill" id="s-nautobot">?</span></div>
    </section>

    <section class="card">
      <h2>Firewall policy (fw1)</h2>
      <ul>
        <li>PROD 10.10.0.0/16 out: ping, web 80 and 443, DNS</li>
        <li>Return traffic of allowed flows: allowed</li>
        <li>Outside to inside, anything new: dropped</li>
        <li>Everything else: dropped and counted</li>
      </ul>
      <div class="cmd"><code id="fwcmd">docker exec clab-lab-fw1 nft list chain inet corefw forward</code><button data-copy="fwcmd">copy</button></div>
    </section>
  </div>
</main>

<script>
const META = {
  spine1:{role:"Spine, cEOS",       mgmt:"172.20.20.11", cli:"cli"},
  spine2:{role:"Spine, cEOS",       mgmt:"172.20.20.12", cli:"cli"},
  leaf1: {role:"Leaf and VTEP, cEOS; link to fw1 on Eth4", mgmt:"172.20.20.21", cli:"cli"},
  leaf2: {role:"Leaf and VTEP, cEOS", mgmt:"172.20.20.22", cli:"cli"},
  host1: {role:"Host on VLAN 110, 10.10.10.11",  mgmt:"172.20.20.101", cli:"sh"},
  host2: {role:"Host on VLAN 110, 10.10.10.12",  mgmt:"172.20.20.102", cli:"sh"},
  fw1:   {role:"Core firewall, nftables",  mgmt:"172.20.20.31",  cli:"sh"},
  inet1: {role:"Internet stand-in, web 80 and 8080", mgmt:"172.20.20.32", cli:"sh"}
};
const COLORS = {running:"var(--ok)", healthy:"var(--ok)", starting:"var(--wait)", unhealthy:"var(--wait)", restarting:"var(--wait)"};
let status = null, selected = null;

const host = location.hostname || "localhost";
document.getElementById("l-gitlab").href = "http://" + host + ":8929";
document.getElementById("l-nautobot").href = "http://" + host + ":8080";
document.getElementById("l-grafana").href = "http://" + host + ":3000";
document.getElementById("l-prometheus").href = "http://" + host + ":9090";

function colorFor(s){ return COLORS[s] || (s ? "var(--bad)" : "var(--unk)"); }
function labelFor(s){ return s === "healthy" ? "running" : (s || "unknown"); }

function paint(){
  const nodes = (status && status.nodes) || {};
  Object.keys(META).forEach(n => {
    const d = document.querySelector('[data-dot="'+n+'"]');
    if (d) d.setAttribute("fill", colorFor(nodes[n] && nodes[n].state));
    const b = document.querySelector('[data-bgp="'+n+'"]');
    if (b) b.textContent = (nodes[n] && nodes[n].bgp) ? "EVPN BGP " + nodes[n].bgp : "";
  });
  ["grafana","prometheus","gitlab","nautobot"].forEach(s => {
    const el = document.getElementById("s-"+s);
    const v = status && status.services && status.services[s];
    el.textContent = labelFor(v);
    el.style.borderColor = colorFor(v);
  });
  if (selected) showNode(selected);
}

function cmd(id, text){
  return '<div class="cmd"><code id="'+id+'">'+text+'</code><button data-copy="'+id+'">copy</button></div>';
}

function showNode(n){
  selected = n;
  document.querySelectorAll(".node").forEach(g => g.classList.toggle("sel", g.dataset.n === n));
  const m = META[n], st = status && status.nodes && status.nodes[n];
  const state = st ? st.state : "unknown";
  let rows = '<table><tr><td>Role</td><td>'+m.role+'</td></tr>'
    + '<tr><td>State</td><td><span class="pill" style="border-color:'+colorFor(state)+'">'+labelFor(state)+'</span></td></tr>'
    + '<tr><td>Mgmt IP</td><td>'+m.mgmt+'</td></tr>'
    + '<tr><td>Container</td><td>clab-lab-'+n+'</td></tr>'
    + (st && st.bgp ? '<tr><td>EVPN BGP</td><td>'+st.bgp+' peers established</td></tr>' : '')
    + '</table>';
  let cmds = "";
  if (m.cli === "cli"){
    cmds = cmd("c1","docker exec -it clab-lab-"+n+" Cli")
         + cmd("c2","docker exec clab-lab-"+n+' FastCli -p 15 -c "show bgp evpn summary"')
         + cmd("c3","ssh admin@"+m.mgmt);
  } else if (n === "fw1"){
    cmds = cmd("c1","docker exec -it clab-lab-fw1 sh")
         + cmd("c2","docker exec clab-lab-fw1 nft list ruleset")
         + cmd("c3","docker exec clab-lab-fw1 tcpdump -ni eth1");
  } else {
    cmds = cmd("c1","docker exec -it clab-lab-"+n+" sh");
    if (n === "host1") cmds += cmd("c2","docker exec clab-lab-host1 curl -m4 http://198.51.100.2/");
    if (n === "host2") cmds += cmd("c2","docker exec clab-lab-host2 ping -c3 10.10.10.11");
  }
  document.getElementById("detail-body").innerHTML = rows + '<div style="margin-top:8px;color:var(--mute);font-size:12.5px">Run on the VM:</div>' + cmds;
}

document.addEventListener("click", e => {
  const g = e.target.closest(".node");
  if (g) { showNode(g.dataset.n); return; }
  const b = e.target.closest("button[data-copy]");
  if (b) {
    const t = document.getElementById(b.dataset.copy).textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(t).then(() => { b.textContent = "copied"; setTimeout(() => b.textContent = "copy", 1200); });
  }
});

async function poll(){
  const feed = document.getElementById("feed");
  try {
    const r = await fetch("status.json?ts=" + Date.now(), {cache:"no-store"});
    if (!r.ok) throw new Error(r.status);
    status = await r.json();
    feed.textContent = "live, updated " + status.updated;
    feed.className = "";
  } catch (err) {
    status = null;
    feed.textContent = "status feed offline - is gui.sh running?";
    feed.className = "off";
  }
  paint();
}
poll(); setInterval(poll, 5000);
const h0 = location.hash.slice(1); if (META[h0]) showNode(h0);
</script>
</body>
</html>
EOF
}

start() {
  ensure_docker
  command -v jq >/dev/null 2>&1 || die "jq is missing (sudo dnf install -y jq)."
  command -v python3 >/dev/null 2>&1 || die "python3 is missing."
  write_files
  stop_quiet
  nohup bash "$GUI_DIR/status.sh" "$GUI_DIR" >/dev/null 2>&1 &
  echo $! > "$GUI_DIR/.status.pid"
  nohup python3 -m http.server "$PORT" --bind 0.0.0.0 --directory "$GUI_DIR" >/dev/null 2>&1 &
  echo $! > "$GUI_DIR/.web.pid"
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    sudo firewall-cmd --permanent --add-port="${PORT}/tcp" >/dev/null 2>&1 || true
    sudo firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  ip=$(hostname -I | awk '{print $1}')
  echo "Lab GUI running: http://$ip:$PORT"
  echo "Stop it with:    $0 stop"
}

stop_quiet() {
  for f in .status.pid .web.pid; do
    [ -f "$GUI_DIR/$f" ] && kill "$(cat "$GUI_DIR/$f")" 2>/dev/null || true
    rm -f "$GUI_DIR/$f"
  done
}

case "${1:-start}" in
  start)  start ;;
  stop)   stop_quiet; echo "stopped" ;;
  status) if [ -f "$GUI_DIR/.web.pid" ] && kill -0 "$(cat "$GUI_DIR/.web.pid")" 2>/dev/null; then
            echo "running on port $PORT"; else echo "not running"; fi ;;
  *) echo "usage: $0 start|stop|status"; exit 1 ;;
esac
