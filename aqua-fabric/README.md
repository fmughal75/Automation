# AQUA Fabric

A home lab that runs a whole network on one server: an Arista EVPN-VXLAN fabric, two GPU-assisted firewalls, identity-based security tags, an SD-WAN, a wireless controller, one dashboard and an operations agent that can let Claude decide. State of the code: December 27, 2026.

It is a lab for learning and research. It has not been security tested by anyone independent, and it is not a product.

![Dashboard overview](docs/dashboard-overview.png)

Watch the whole lab in 75 seconds: [docs/aqua-fabric-75s.mp4](docs/aqua-fabric-75s.mp4). It is an animation built from real screens and logged results.

## What changed on December 27

![Before and after](docs/what-changed.png)

- **Second firewall.** fw1 (leaf1) and fw2 (leaf2) both carry traffic and share their connection table. A watchdog takes a failed firewall out of the path.
- **Second GPU node.** Both nodes answer rule questions. If both are gone, the firewall uses the CPU.
- **Third leaf.** leaf3 started empty, fetched its own config and joined.
- **Provision page.** VLANs, subnets, ports, leaves and firewall rules from the dashboard, with a preview before anything changes.
- **Ops agent, "Own" mode.** Claude can decide the requests that used to wait for a person, inside limits that are fixed in the code.

Added later the same day, after the pictures and the video were made, so they don't show it:

- **Intrusion prevention and malware checks.** Suricata runs beside each firewall, with ClamAV for files. See [Security checks behind the rules](#security-checks-behind-the-rules).
- **Signed GPU messages.** The GPU nodes and firewalls only accept messages signed with a shared key.
- **Flood limit.** One source can open at most 200 new connections a second.

## How it fits together

```
                 spine1            spine2
               /    |    \       /    |   \
          leaf1        leaf2         leaf3        EVPN-VXLAN, BGP
          /   \        /   \           |
      host1   fw1 == fw2   host2     host3        == shared connection table
                \    /
              web server (outside)

  fw1, fw2  ->  AD + RADIUS   which security tag has this host?
            ->  2 GPU nodes   which rule matches first?
  branch 1  ==  branch 2      two WireGuard paths, BGP, path monitoring
```

**A new flow, step by step**

1. nftables on the firewall holds the first packet. A source that opens new connections too fast is dropped here.
2. The agent asks RADIUS for the source's tag. No tag, or a tag pair the policy denies: drop.
3. A GPU node compares all rules at once. The first matching rule in the list wins. No match: drop.
4. If the answer is pass, the Linux kernel remembers the flow and the GPU is not asked again.
5. If intrusion prevention is on, Suricata looks at what the rules let through and can still block it.

**VXLAN.** VLAN 110 is VNI 10110 on every leaf (VLAN number + 10000), gateway 10.10.10.1 on all of them. The spines only route IP.

## Security checks behind the rules

`fabric/ips.sh` and `fabric/guard.sh` add these to both firewalls. They are optional, and the lab works without them.

| Check | What it does |
|---|---|
| Intrusion prevention | Suricata 8.0.9 with the Emerging Threats Open rules. `detect` only reports. `prevent` blocks, but from the feed only the rules marked high confidence and major or critical |
| Applications and sites | `fabric/ips/apps.yml` blocks by application or site name, whatever the port |
| Malware | ClamAV checks files seen by Suricata and adds bad ones to a block list |
| Signed GPU messages | HMAC-SHA256 with a random number per question, so a forged or replayed answer is ignored |
| Flood limit | 200 new connections a second per source, 400 at once |

Know the limits:

- The first copy of an unknown bad file gets through. Later copies were blocked after 26 to 28 seconds.
- It can't see inside HTTPS. It only sees the site name and other connection details.
- If Suricata stops, traffic goes on without it. The firewall rules keep working.
- GPU messages are signed, not encrypted. All nodes share one key.
- ClamAV needs about 1.3 GB of memory.

## Compared with commercial firewalls

![What each firewall has](docs/what-each-firewall-has.png)

The picture was made before intrusion prevention and malware checks were added. Features only, taken from public documents. Nothing was measured against a commercial firewall.

## The dashboard

| Page | Picture |
|---|---|
| Firewall: rules, state of both firewalls and GPU nodes | ![Firewall](docs/dashboard-firewall.png) |
| Ops agent: checks, decisions and the reasons | ![Ops agent](docs/dashboard-ops.png) |
| Provision: change the network, preview first | ![Provision](docs/dashboard-provision.png) |
| Security tags | ![Security tags](docs/dashboard-sgt.png) |
| SD-WAN | ![SD-WAN](docs/dashboard-sdwan.png) |

The Wireless page manages OpenWrt access points: Wi-Fi names, security, channels, power and fast roaming. No access point has joined yet.

## The ops agent and Claude

Every 10 seconds the agent checks the lab. Modes: Off, Watch, Auto and Own. In Own mode, a request that would wait for a person goes to Claude, which answers approve, reject or ask. It has no tools and no access to the lab. `src/console/ops.py` then checks the answer:

- never turns security tags off and never pushes someone's unfinished rule edits
- new allow rules only from one inside host to one address, never SSH and other sensitive ports, nothing from outside
- at most 3 security changes and 40 questions in 24 hours
- lab tests run before and after a security change, and a change that fails a test is undone

It asks `claude-mythos-5-2` first and uses `claude-fable-5-2` when the key has no access to it. You need your own Claude API key: `./console.sh ai-key`. Requests contain lab addresses, rules and check results, and using the API costs money.

## What was measured

| Test on December 27 | Result |
|---|---|
| Firewall agent frozen | longest pause 0.06 s |
| Outside cable cut | longest pause 0.2 s |
| Switch port shut | longest pause 3.3 s |
| Downloads during these tests | none broke |
| Rules pushed under traffic | 0 of 90 connections failed |
| Lab traffic tests, firewall tests, ANTA | 6 of 6, 6 of 6, 23 passed |
| Average GPU verdict on the live network, before signing was added | 0.88 ms |
| Test attack, Shellshock request, EICAR test virus, blocked site | all blocked, on both firewalls |
| Suricata stopped | normal web traffic went on |
| Test virus inside a zip file | found by ClamAV, later copies blocked after 26 to 28 s |
| Firewall failover during a download, intrusion prevention on | download intact, 2 of 2 |
| Unsigned questions, and questions with a wrong key, to both GPU nodes | ignored |
| Flood from host1 through fw1 | 462 of 1,054 new connections passed, 592 dropped |
| Flood from host2 through fw2 | 469 of 1,170 new connections passed, 701 dropped |
| host3 loading pages during each flood | 8 of 8 pages |

The attacks were harmless test patterns made by the scripts, not real malware or a real attacker.

The matching speed itself is measured in [`../gpu-rule-matching`](../gpu-rule-matching).

## Not tested yet

- A full restart of the server with both firewalls and leaf3
- Adding a subnet, a port or a firewall rule from the Provision page
- A Claude approval on the live lab. All 7 of its real decisions so far on new allow rules were rejections. Approval and undo were tested with simulated answers
- Any real access point
- Intrusion prevention and malware checks against real attacks, and their effect on throughput
- A third branch. The SD-WAN is built for two

## What is in this folder

| Path | Contents |
|---|---|
| `scripts/` | The scripts that build and run everything. They are the originals: most files below are unpacked from them |
| `fabric/` | Provision page, config editor and zero-touch joining of new leaves. `ips.sh` and `ips/`: intrusion prevention and malware checks. `guard.sh`: signed GPU messages and flood test |
| `clab/`, `avd/` | The topology and network services as they run now, for reading. `lab.sh` writes the starting versions |
| `src/agent/` | Firewall agent, watchdog (`fw_guard.py`), nftables rules, tag policy |
| `src/console/` | Dashboard, ops agent, Claude decision container, wireless controller |
| `docs/` | Pictures and the video |

## Running it

Needs a Linux server with Docker (built on Oracle Linux 9, 16 GB of memory or more), the Arista cEOS image, which you download from Arista yourself, and one or two Ubuntu machines with an NVIDIA GPU. Read the scripts first: they start many containers and change network settings.

1. Copy `scripts/*` and `fabric/` into `~/lab`.
2. Replace the placeholder logins `change-me-lab` and `change-me-radius` everywhere in that copy. Use the same value in every file.
3. Set your GPU machines with `GPU_HOSTS=<address>,<address>` and `GPU_USER=<login>`. The 192.168.86.x addresses are private lab defaults.
4. `./deploy-all.sh` builds the lab. `GPU_USER=<login> ./start-all.sh` brings it back after a reboot.
5. Optional: `./fabric/guard.sh check`, `gpu`, `install`, then `test`. It creates its own key, which stays in `fabric/data/`. The GPU machines need SSH with a key and a password-free restart of the `aquafw-gpu` service. Their addresses go in `GPU_HOSTS`, here separated by spaces.
6. Optional: `./fabric/ips.sh check`, `install`, `test`, then `prevent`, and `av-on` for ClamAV. `IPS_UNIT=2 ./fabric/ips.sh test` tests the second firewall.

A lab host without a security tag is dropped. Give a new one its tag with `./fabric/fabric.sh tag 10.10.10.13 20`.

The passwords for GitLab, Nautobot and Grafana are generated on the first run and stay in `~/lab/.env`. The switches use containerlab's default login. This cleaned copy has not been installed from scratch.
