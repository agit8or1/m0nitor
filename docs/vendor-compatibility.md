# Vendor compatibility matrix

<!-- Generated from docs/roadmap.json and app/netmon/vendors.py by scripts/dev_status.py. -->

**1 of 24** device profiles are verified on a real device; 20 have a vendor parser that passes synthetic tests only; 3 are generic profiles (flows, SNMP, syslog stored and categorized by keyword, no firewall decisions).

Implementation and verification are separate columns. A parser that exists and passes tests is implemented, but it is **not** full support: field positions and export behaviour vary by firmware. A profile is verified only after the [field validation](field-validation.md) procedure passes on real hardware.

| Device | Implementation | Parser tests (synthetic) | Lab validation | Real-device validation | Firewall decisions | Blocking adapter | Overall |
|---|---|---|---|---|---|---|---|
| OPNsense (`opnsense`) | vendor parser `opnsense` | ✅ pass | — | ✅ yes | yes | opnsense | **Verified on hardware** |
| pfSense (`pfsense`) | vendor parser `opnsense` | ✅ pass | — | — | yes | pfsense (fake firewall only) | **Implemented, awaiting verification** |
| Fortinet FortiGate (`fortigate`) | vendor parser `fortigate` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Palo Alto Networks PAN-OS (`panos`) | vendor parser `panos` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Cisco ASA (`cisco_asa`) | vendor parser `cisco` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Cisco Firepower / FTD (`cisco_ftd`) | vendor parser `cisco` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Cisco IOS / IOS-XE (`cisco_ios`) | vendor parser `cisco` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Cisco Meraki MX (`meraki`) | vendor parser `meraki` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Juniper SRX / Junos (`junos`) | vendor parser `junos` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| MikroTik RouterOS (`mikrotik`) | vendor parser `mikrotik` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Ubiquiti UniFi gateways / UDM (`unifi`) | vendor parser `netfilter` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Ubiquiti EdgeRouter / EdgeOS (`edgeos`) | vendor parser `netfilter` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| VyOS (`vyos`) | vendor parser `netfilter` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Linux nftables / iptables (`linux`) | vendor parser `netfilter` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| OpenWrt (`openwrt`) | vendor parser `netfilter` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| DD-WRT (`ddwrt`) | vendor parser `netfilter` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Sophos Firewall (SFOS) (`sophos`) | vendor parser `kv` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| SonicWall (SonicOS) (`sonicwall`) | vendor parser `kv` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| WatchGuard Firebox (`watchguard`) | vendor parser `watchguard` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Check Point (Gaia) (`checkpoint`) | vendor parser `kv` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| Huawei (USG / AR / CE) (`huawei`) | vendor parser `huawei` | ✅ pass | — | — | yes | — | **Implemented, awaiting verification** |
| HPE Aruba (CX / AOS-S) (`aruba`) | generic (`generic` keyword categories) | ✅ pass | — | — | no | — | **Generic profile, awaiting verification** |
| TP-Link Omada (`omada`) | generic (`generic` keyword categories) | ✅ pass | — | — | no | — | **Generic profile, awaiting verification** |
| Generic router / switch / firewall (`generic`) | generic (`generic` keyword categories) | ✅ pass | — | — | no | — | **Generic profile, awaiting verification** |

Notes:

- **OPNsense**: Reference deployment, OPNsense 26.x: flows, logs, IDS, DNS, API inventory and blocking.
- **pfSense**: Uses the OPNsense filterlog parser; softflowd capture mode (WAN only). No hardware available to the project.
- **Fortinet FortiGate**: Routed NAT attribution fixture-tested. No hardware available to the project.
- **MikroTik RouterOS**: Log lines carry no action: only a log prefix naming it counts as a block.
- **Ubiquiti UniFi gateways / UDM**: Flow export depends on the UniFi Network version and gateway model.
- **Sophos Firewall (SFOS)**: Flow export depends on the SFOS version.
- **WatchGuard Firebox**: Flow export is not documented for Fireware.
- **HPE Aruba (CX / AOS-S)**: Generic flows, SNMP and syslog storage; no vendor parser.
- **TP-Link Omada**: Generic syslog storage; no documented flow export.
- **Generic router / switch / firewall**: Any standard exporter; syslog categorized by keyword only.

- *Parser tests* = a test module in `app/tests` exercises the parser by name with synthetic log lines written from the vendor's documented format.
- *Lab validation* = checked against the vendor's software or hardware in a lab (none yet).
- *Real-device validation* = the [field validation](field-validation.md) procedure passed on a real device.

Per-protocol capabilities (NetFlow, IPFIX, sFlow, syslog transports, SNMP, parsed categories) are in [vendors.md](vendors.md). Roadmap items for vendor work: [roadmap → vendor compatibility](ROADMAP.md#firewall-and-network-vendor-compatibility).
