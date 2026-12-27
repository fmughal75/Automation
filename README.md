# Automation

Network automation labs and GPU packet-classification research by Faisal Mughal.

## AQUA Fabric (current lab)

[`aqua-fabric/`](aqua-fabric/) holds the full lab: EVPN-VXLAN fabric, two active GPU-assisted firewalls with intrusion prevention and malware checks, SD-WAN, wireless controller, dashboard and an operations agent that can let Claude decide. It has pictures, a 75-second video and a list of what is and isn't tested.

## GPU rule matching (current)

[`gpu-rule-matching/`](gpu-rule-matching/) holds the code and raw measurements for the paper "When Does GPU Rule Matching Pay? A Measured Comparison Against Linear Scan and Tuple Space Search" (2026). Start there.

## Earlier AQUA-FW documents (superseded)

These files are from March to July 2026. They describe a wider design and contain early figures and claims that the 2026 paper replaces, including "O(1)" or constant latency, speedups over CPU and ASIC, and an estimated effectiveness score. Please use the paper's measurements instead.

- `aqua-fw-README.md`
- `aqua-fw-proposal-FINAL-1.docx`
- `AQUA-FW_Three_IEEE_Papers.md`

## Labs

- `full-documentation.md`, `full-documentation-1.md`: EVPN-VXLAN and AIOps home lab build notes
- `AI_GPU_Cluster_Design_Guide-1.md`: GPU cluster network design notes
- `cml_lab.yaml`, `mini-e2e-cert-lab_deployment_package.zip`: IOS-XE EVPN-VXLAN lab for Cisco Modeling Labs
