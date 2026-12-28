# m0nitor roadmap

<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->

Not commitments; items are ordered roughly by value within each category. m0nitor is **pre-release**: it runs in production on the maintainer's network, there is no installer yet and interfaces may change between versions.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="dev-status-dark.svg">
  <img src="dev-status.svg" alt="Development completion 95%, testing and validation 79%, production readiness 63%" width="880">
</picture>

**Development completion 95%** · **Testing & validation 79%** · **Production readiness 63%** — 140 current-release features (v2.13, roadmap as of 2026-12-28). 21 future-release items and 10 verification tasks are listed but not counted.

Related: [how progress is measured](roadmap-methodology.md) · [vendor compatibility matrix](vendor-compatibility.md) · [field validation](field-validation.md) · [changelog](../CHANGELOG.md) · machine-readable: [roadmap.json](roadmap.json), [dev-status.json](dev-status.json)

## How progress is measured

Three separate measures over the current-release features; they are never combined into one number. Details: [roadmap-methodology.md](roadmap-methodology.md).

| Measure | Per feature | Shown here |
|---|---|---|
| **Development completion** | implemented 100%, substantially implemented 75%, partially implemented 50%, early implementation 25%, not started 0% | 95% (130 of 140 fully implemented) |
| **Testing & validation** | verified 100%, partly verified 75%, automated tests 50%, not tested 0% | 79% (89 verified on real data) |
| **Production readiness** | ready = implemented, verified on real data, nothing blocking | 63% (89 of 140 ready) |

A feature is not incomplete because it is untested: that shows in the second and third measures. Evidence: `production` = in use on the reference deployment (OPNsense); `staging` = checked on a staging copy against the reference deployment's real data; `lab` = measured in an isolated lab or benchmark stack; `ci` = CI only (accepted as verification for test, CI and documentation tooling). *Automated tests* means the listed test files exercise the feature with synthetic data.

## Progress by category

| Category | Development | Testing & validation | Production ready | Features | Future |
|---|---|---|---|---|---|
| [NetFlow, IPFIX and sFlow collection](#netflow-ipfix-and-sflow-collection) | `██████████` 100% | 66% | 33% | 9 | 0 |
| [Syslog collection and normalization](#syslog-collection-and-normalization) | `████████░░` 87% | 68% | 50% | 8 | 1 |
| [SNMP monitoring](#snmp-monitoring) | `█████████░` 90% | 60% | 40% | 5 | 1 |
| [Device discovery and inventory](#device-discovery-and-inventory) | `████████░░` 87% | 75% | 62% | 8 | 1 |
| [Firewall and network vendor compatibility](#firewall-and-network-vendor-compatibility) | `██████████` 100% | 87% | 75% | 4 | 1 |
| [Traffic analysis](#traffic-analysis) | `██████████` 100% | 88% | 77% | 9 | 0 |
| [NAT attribution](#nat-attribution) | `██████████` 100% | 80% | 60% | 5 | 0 |
| [Geographic mapping](#geographic-mapping) | `██████████` 100% | 100% | 100% | 5 | 1 |
| [IDS and security detection](#ids-and-security-detection) | `████████░░` 87% | 84% | 75% | 8 | 0 |
| [DNS analysis](#dns-analysis) | `█████████░` 91% | 87% | 66% | 6 | 1 |
| [Zeek integration](#zeek-integration) | `██████████` 100% | 37% | 25% | 4 | 1 |
| [Threat intelligence](#threat-intelligence) | `██████████` 100% | 70% | 40% | 5 | 1 |
| [Baseline learning and anomaly detection](#baseline-learning-and-anomaly-detection) | `██████████` 100% | 100% | 100% | 4 | 1 |
| [Incident management and investigation](#incident-management-and-investigation) | `█████████░` 95% | 91% | 83% | 6 | 0 |
| [Alerting and notifications](#alerting-and-notifications) | `██████████` 100% | 71% | 37% | 8 | 0 |
| [Wallboards and reporting](#wallboards-and-reporting) | `██████████` 100% | 62% | 50% | 4 | 2 |
| [Network exposure analysis](#network-exposure-analysis) | `███████░░░` 75% | 75% | 75% | 4 | 1 |
| [Performance and scalability](#performance-and-scalability) | `█████████░` 95% | 87% | 66% | 6 | 1 |
| [Privacy and security hardening](#privacy-and-security-hardening) | `██████████` 100% | 84% | 69% | 13 | 1 |
| [External integrations](#external-integrations) | `██████████` 100% | 50% | 0% | 1 | 5 |
| [Installation and upgrades](#installation-and-upgrades) | `████████░░` 80% | 80% | 80% | 5 | 1 |
| [User interface and experience](#user-interface-and-experience) | `█████████░` 97% | 86% | 66% | 9 | 0 |
| [Testing and production readiness](#testing-and-production-readiness) | `██████████` 100% | 100% | 100% | 4 | 1 |
| **Overall** | `█████████░` **95%** | **79%** | **63%** | **140** | 21 |

## Not yet fully implemented (current release)

| Feature | Implementation | Testing | Notes |
|---|---|---|---|
| Authentication events view <sub>`sys.auth-view`</sub> | Not started (0%) | Not tested | Carried over from the previous roadmap. Configuration changes already have their own evidence page. |
| Interface errors and utilization thresholds as findings <sub>`snmp.interface-alerts`</sub> | Partially implemented (50%) | Not tested | Interface errors and discards from SNMP already turn the firewall-resources health check to warning. Utilization thresholds and findings are not built. |
| Inventory names follow the device identity, not the address <sub>`disc.inventory-identity`</sub> | Not started (0%) | Not tested | Names are still stored per address. |
| Detection-test scenarios for IDS and firewall-log rules <sub>`ids.dtest-more`</sub> | Not started (0%) | Not tested | Carried over from the previous roadmap. Traffic rules are covered today. |
| Server page DNS card (transport and names with correlation confidence) <sub>`dns.server-card`</sub> | Partially implemented (50%) | Partly verified | Names appear under remote addresses; the dedicated server card is carried over from the previous roadmap. |
| Incident export (report for a ticket or customer) <sub>`inc.export`</sub> | Substantially implemented (75%) | Automated tests | Evidence export as JSON per incident (analyst role, audited). A formatted report for a ticket or customer is not built. |
| External exposure checks: certificate expiry for published services (own addresses, opt-in) <sub>`ex.certs`</sub> | Not started (0%) | Not tested | Carried over from the previous roadmap. |
| Detector keeps its schedule when ClickHouse queries time out <sub>`perf.detector`</sub> | Substantially implemented (75%) | Partly verified | The new-destination rule was fixed in v1.63; a run can still stall behind slow queries. |
| Installer script for a fresh host <sub>`inst.installer`</sub> | Not started (0%) | Not tested | Carried over from the previous roadmap. |
| Every page labels devices by identity rather than address <sub>`ui.identity-labels`</sub> | Substantially implemented (75%) | Partly verified | New pages and findings use the identity; older pages still show the address label. |

## Implemented, awaiting verification

41 features are implemented and count fully towards development completion, but are not yet verified on real traffic or hardware: NetFlow v5 (`col.netflow-v5`, automated tests), IPFIX on 2055 and 4739 (`col.ipfix`, automated tests), sFlow v5 on 6343 (`col.sflow`, automated tests), Export check: templates, sequence gaps, duplicates, clock drift and sampling (flowdiag --record) (`col.flowdiag`, automated tests), Several firewalls and sites in one installation (`col.multi-site`, automated tests), Several LAN interfaces per firewall (physical, VLAN, bridge) (`col.multi-lan`, automated tests), Vendor parsers for 17 more firewall families, normalized to common categories (`sys.vendor-parsers`, automated tests), Generic syslog stored and categorized by keyword (no firewall decisions) (`sys.generic`, automated tests), Server authentication logs (sshd, sudo, su) (`sys.host-auth`, automated tests), SNMPv3 (auth and privacy) with sealed secrets (`snmp.v3`, automated tests), SNMP polling of other vendors' devices (`snmp.multivendor`, automated tests), IPv6 neighbour table and DHCP leases as identity evidence (`disc.ndp-dhcp`, automated tests), Settings → Devices: additional routers and switches with supported / configured / receiving per protocol (`disc.devices`, automated tests), Approval-gated blocking on pfSense (REST API package) (`ven.pfsense-block`, automated tests), LAN-to-LAN traffic that does not cross the firewall (`tr.lan-lan`, automated tests), IPv6 parity in every traffic view (`tr.ipv6`, automated tests), wan_only tier for capture-mode exporters (no LAN side) (`nat.wan-only`, automated tests), In-app guided NAT validation (`nat.guided`, automated tests), Rules over device events: VPN, interface, routing, HA, configuration, failed logins (`ids.device-events`, partly verified), Answer and TTL correlation from Zeek dns.log (`dns.answers`, automated tests), Zeek dns, conn, ssl, http and notice JSON ingestion (`zeek.ingest`, automated tests), Zeek sensor as a compose profile (pinned zeek 9.0.0, read-only, capture caps) (`zeek.script`, not tested), Proxmox mirror-port helper (host/pve-mirror) (`zeek.mirror`, not tested), IDS findings that cite exploited CVEs are marked (`ti.ids-cve`, automated tests), Server software matched against current CVEs (`ti.software`, automated tests), Optional address and domain reputation feeds for hunts (`ti.feeds`, automated tests), Email, SMS, webhook, Slack, Teams, Discord and ntfy (`al.channels`, automated tests), Routing by severity and category, quiet hours, rate limits and dedup per incident (`al.routing`, partly verified), Maintenance windows mute notifications (`al.maintenance`, automated tests), Auto-response enforcing blocks (`al.autoresp-live`, automated tests), Health notifications (off by default) (`al.health`, automated tests), Visual wallboard editor, per-tile settings, rotation, import/export and wall-sized flow map (`rep.wallboard-editor`, automated tests), Daily summary notification (`rep.daily`, not tested), Background loops (detector, ingest, health, SNMP, Zeek) recover from database errors (`perf.loop-recovery`, automated tests), Viewer, analyst and admin roles (`sec.roles`, automated tests), Per-user firewall restrictions on every page and API (`sec.site-restrict`, automated tests), Weekly audit report, test coverage with floors, and a code quality ratchet (complexity, size, duplication, silent exception handlers, mypy, dead code) (`sec.quality-audit`, automated tests), Abuse list: repeated blocked scanners and attackers from findings, with dated reasons, review, export and a firewall feed (`sec.abuse-list`, automated tests), Outbound webhook carrying findings and incidents as JSON (`int.webhook`, automated tests), Per-firewall onboarding test (`ui.onboarding`, automated tests), Settings → About: version, license and the Security & Code Quality practices, with links to the security policy and live checks (`ui.about`, automated tests).

## NetFlow, IPFIX and sFlow collection

`████████████████████` **100%** developed · 66% testing & validation · 33% production ready · docs: [architecture.md](architecture.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Akvorado pipeline: inlet, Kafka, outlet and ClickHouse flow storage <sub>`col.pipeline`</sub> | Implemented | Verified (production) | Ready | v1.05 | Runs on the reference deployment since 2026-10-29. |
| NetFlow v9 from OPNsense (WAN and LAN, per host after NAT) <sub>`col.netflow-v9`</sub> | Implemented | Verified (production) | Ready | v1.05 | The reference deployment's only flow source. |
| NetFlow v5 <sub>`col.netflow-v5`</sub> | Implemented | Automated tests | Not yet | v1.05 | Decoded by Akvorado; flowdiag decoder tests are synthetic. No v5 exporter has been checked. Tests: `test_flowdiag.py`. |
| IPFIX on 2055 and 4739 <sub>`col.ipfix`</sub> | Implemented | Automated tests | Not yet | v1.05 | Synthetic decoder tests only; no IPFIX exporter has been checked. Tests: `test_flowdiag.py`. |
| sFlow v5 on 6343 <sub>`col.sflow`</sub> | Implemented | Automated tests | Not yet | v1.05 | Synthetic decoder tests only; no sFlow agent has been checked. Tests: `test_flowdiag.py`. |
| Export check: templates, sequence gaps, duplicates, clock drift and sampling (flowdiag --record) <sub>`col.flowdiag`</sub> | Implemented | Automated tests | Not yet | v1.59 | Tested on synthetic packets; the recorded export check has not been published for a real exporter. Tests: `test_flowdiag.py`. |
| Collector ports open only to registered device addresses <sub>`col.host-acl`</sub> | Implemented | Verified (production) | Ready |  | Host firewall rendered from the configured sites (netmon-apply-sites). v1.99 tests owner-only status writes in scripts/test_output_permissions.py with synthetic files only. v2.00 adds synthetic tests for configuration permissions and Caddy rollback. No live validation. |
| Several firewalls and sites in one installation <sub>`col.multi-site`</sub> | Implemented | Automated tests | Not yet | v1.41 | Tests and the demo use several sites; the reference deployment has one firewall. Tests: `test_sites.py`, `test_access.py`. |
| Several LAN interfaces per firewall (physical, VLAN, bridge) <sub>`col.multi-lan`</sub> | Implemented | Automated tests | Not yet | v1.68 | Requested in issue #18. The reference deployment has one LAN interface; multi-LAN is tested with synthetic data and the query shape was checked against ClickHouse. Tests: `test_lan_interfaces.py`. |

## Syslog collection and normalization

`█████████████████░░░` **87%** developed · 68% testing & validation · 50% production ready · docs: [vendors.md](vendors.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Remote syslog over UDP and TCP on 5514 (rsyslog, per-source rate limits) <sub>`sys.ingest`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| OPNsense filterlog: allow/deny decisions, rule, interface and direction <sub>`sys.filterlog`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Suricata EVE alerts <sub>`sys.suricata`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| OPNsense audit, VPN and gateway events <sub>`sys.opnsense-events`</sub> | Implemented | Verified (production) | Ready | v1.05 | Configuration changes feed What changed?. |
| Vendor parsers for 17 more firewall families, normalized to common categories <sub>`sys.vendor-parsers`</sub> | Implemented | Automated tests | Not yet | v1.14 | Synthetic fixtures from documented formats. See the vendor compatibility matrix. Tests: `test_vendors.py`. |
| Generic syslog stored and categorized by keyword (no firewall decisions) <sub>`sys.generic`</sub> | Implemented | Automated tests | Not yet | v1.14 | No generic device sends to the reference deployment. Tests: `test_vendors.py`. |
| Server authentication logs (sshd, sudo, su) <sub>`sys.host-auth`</sub> | Implemented | Automated tests | Not yet |  | Tests: `test_health_dns.py`. |
| Authentication events view <sub>`sys.auth-view`</sub> | Not started | Not tested | Not yet |  | Carried over from the previous roadmap. Configuration changes already have their own evidence page. |

Future releases (not counted): TLS syslog (RFC 5425) on the monitor (`sys.tls`).

## SNMP monitoring

`██████████████████░░` **90%** developed · 60% testing & validation · 40% production ready · docs: [firewall-resource-requirements.md](firewall-resource-requirements.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Interface counters over SNMP v2c from OPNsense <sub>`snmp.counters`</sub> | Implemented | Verified (production) | Ready | v1.05 | Checked against the firewall on 2026-10-29. |
| SNMPv3 (auth and privacy) with sealed secrets <sub>`snmp.v3`</sub> | Implemented | Automated tests | Not yet |  | Tests: `test_devices.py`, `test_secretbox.py`. |
| Firewall CPU, memory and state-table discovery for the capacity planner <sub>`snmp.resources`</sub> | Implemented | Verified (production) | Ready | v1.28 |  |
| SNMP polling of other vendors' devices <sub>`snmp.multivendor`</sub> | Implemented | Automated tests | Not yet | v1.14 | Tests: `test_devices.py`, `test_counters.py`. |
| Interface errors and utilization thresholds as findings <sub>`snmp.interface-alerts`</sub> | Partially implemented | Not tested | Not yet |  | Interface errors and discards from SNMP already turn the firewall-resources health check to warning. Utilization thresholds and findings are not built. |

Future releases (not counted): Optional LibreNMS adapter for interface counters (`snmp.librenms`).

## Device discovery and inventory

`█████████████████░░░` **87%** developed · 75% testing & validation · 62% production ready · docs: [devices.md](devices.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Discovery from traffic and the firewall's ARP table <sub>`disc.arp`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| IPv6 neighbour table and DHCP leases as identity evidence <sub>`disc.ndp-dhcp`</sub> | Implemented | Automated tests | Not yet | v1.41 | Needs two optional API privileges that the reference deployment has not granted. Tests: `test_identity.py`. |
| Persistent device identity across address changes <sub>`disc.identity`</sub> | Implemented | Verified (production) | Ready | v1.41 |  |
| Identity review: merge, separate, undo and rename with audit <sub>`disc.identity-review`</sub> | Implemented | Verified (staging) | Ready | v1.41 | Staging run on real ARP data: no false suggestions. |
| Device type and vendor classification <sub>`disc.types`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Inventory names, expected devices and owners <sub>`disc.inventory`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Settings → Devices: additional routers and switches with supported / configured / receiving per protocol <sub>`disc.devices`</sub> | Implemented | Automated tests | Not yet | v1.14 | Only the site firewall sends to the reference deployment; additional devices are shown in the demo. Tests: `test_devices.py`. |
| Inventory names follow the device identity, not the address <sub>`disc.inventory-identity`</sub> | Not started | Not tested | Not yet |  | Names are still stored per address. |

Future releases (not counted): Optional NetBox adapter for inventory and prefixes (`disc.netbox`).

## Firewall and network vendor compatibility

`████████████████████` **100%** developed · 87% testing & validation · 75% production ready · docs: [vendor-compatibility.md](vendor-compatibility.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| OPNsense 26.x: flows, logs, IDS, DNS, API inventory, GeoIP policy and blocking <sub>`ven.opnsense`</sub> | Implemented | Verified (production) | Ready | v1.05 | The VERIFIED profile. |
| 24 device profiles with a generated compatibility table kept in sync by tests <sub>`ven.profiles`</sub> | Implemented | Verified (ci) | Ready | v1.14 |  |
| Approval-gated blocking on pfSense (REST API package) <sub>`ven.pfsense-block`</sub> | Implemented | Automated tests | Not yet | v1.14 | Tested against a fake firewall only. Tests: `test_sites.py`, `test_vendors.py`. |
| Field validation procedure and result template <sub>`ven.field-procedure`</sub> | Implemented | Verified (ci) | Ready | v1.59 | docs/field-validation.md. |

Verification tasks: pfSense real-device validation (softflowd capture mode, UDP filterlog, REST blocking) (`ven.pfsense`) — Not started, blocked by: No pfSense hardware available to the project.; FortiGate real-device validation (NetFlow v9/IPFIX per interface, key=value syslog) (`ven.fortigate`) — Not started, blocked by: No FortiGate hardware available to the project.; Real-device validation of the remaining 17 PARTIAL families (`ven.others`) — Not started; Aruba, Omada and generic devices on real hardware (`ven.generic`) — Not started.

Future releases (not counted): Blocking adapters for other vendors (`ven.enforcement`).

## Traffic analysis

`████████████████████` **100%** developed · 88% testing & validation · 77% production ready · docs: [maps.md](maps.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Per-server bandwidth and history <sub>`tr.servers`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Connections with direction, protocol, port, country and organization filters <sub>`tr.connections`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Countries and organizations (ASN) views <sub>`tr.countries`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Advanced flow explorer (Akvorado console) <sub>`tr.explorer`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| What changed? period comparisons in each firewall's time zone <sub>`tr.what-changed`</sub> | Implemented | Verified (production) | Ready | v1.42 |  |
| Application dependency map with outage impact <sub>`tr.apps`</sub> | Implemented | Verified (staging) | Ready | v1.47 | Staging on real data: 22 dependencies over 7 days in 0.6 s. No applications defined on the reference deployment yet. |
| Segmentation policies checked against observed traffic <sub>`tr.segments`</sub> | Implemented | Verified (staging) | Ready | v1.46 | Staging on real data flagged a development port used from VPN clients. |
| LAN-to-LAN traffic that does not cross the firewall <sub>`tr.lan-lan`</sub> | Implemented | Automated tests | Not yet | v1.05 | Through the optional Zeek sensor on a mirror port (by design: flows that never cross the firewall cannot be exported by it). No sensor runs on the reference deployment. Tests: `test_health_dns.py`. |
| IPv6 parity in every traffic view <sub>`tr.ipv6`</sub> | Implemented | Automated tests | Not yet | v1.05 | IPv6 addresses are handled in code and tests; the reference network carries little IPv6. Tests: `test_block.py`, `test_geoblocks.py`. |

## NAT attribution

`████████████████████` **100%** developed · 80% testing & validation · 60% production ready · docs: [nat-attribution.md](nat-attribution.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Shared outbound NAT attributed to LAN hosts from the return path, with confidence tiers <sub>`nat.return-path`</sub> | Implemented | Verified (production) | Ready | v1.05 | Manual two-host upload check on OPNsense: both hosts high, sum equals WAN egress. |
| 1:1 NAT and port-forward mapping <sub>`nat.one-to-one`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Unanswered connections, asymmetric routing, duplicates and export loss handled without over-attribution <sub>`nat.honest`</sub> | Implemented | Verified (ci) | Ready | v1.59 | Scenario tests against a real ClickHouse in CI. |
| wan_only tier for capture-mode exporters (no LAN side) <sub>`nat.wan-only`</sub> | Implemented | Automated tests | Not yet | v1.59 | Needs a pfSense softflowd run. Tests: `test_nat_scenarios.py`. |
| In-app guided NAT validation <sub>`nat.guided`</sub> | Implemented | Automated tests | Not yet | v1.59 | Not yet run on the reference deployment. Tests: `test_nat_scenarios.py`, `test_onboarding.py`. |

## Geographic mapping

`████████████████████` **100%** developed · 100% testing & validation · 100% production ready · docs: [geoip.md](geoip.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Country and ASN lookup (IPinfo) <sub>`geo.country-asn`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| City-level placement (DB-IP) <sub>`geo.city`</sub> | Implemented | Verified (production) | Ready | v1.05 | v2.05: City metadata and refresh errors omit backend details. Synthetic checks in app/tests/test_dashboard_privacy.py. |
| World map: arcs, zoom, tooltips with WAN address or alias, LAN hosts and reverse DNS <sub>`geo.map`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Live GeoIP policy from OPNsense: policy vs. enforcement <sub>`geo.policy`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Logged blocks by country over 7 days <sub>`geo.blocks`</sub> | Implemented | Verified (production) | Ready | v1.61 | v2.05: Country database paths and rule lookup errors stay private. Synthetic checks in app/tests/test_dashboard_privacy.py. |

Future releases (not counted): GeoIP policy read from other vendors (`geo.policy-vendors`).

## IDS and security detection

`█████████████████░░░` **87%** developed · 84% testing & validation · 75% production ready · docs: [alerting.md](alerting.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Suricata IDS alerts as findings <sub>`ids.suricata`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Flow rules: new country or network, outbound volume, unexpected inbound, fan-out, beaconing <sub>`ids.flow-rules`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Blocked-traffic patterns from firewall logs <sub>`ids.fw-rules`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Every finding carries evidence, query, baseline, alternatives and next steps <sub>`ids.explainable`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Rules over device events: VPN, interface, routing, HA, configuration, failed logins <sub>`ids.device-events`</sub> | Implemented | Partly verified (production) | Not yet | v1.14 | OPNsense events verified; other vendors' events fixture-only. |
| Detection tests on synthetic data and rule-change replay <sub>`ids.dtest`</sub> | Implemented | Verified (staging) | Ready | v1.50 | All six scenarios ran through the real rules on real ClickHouse. v2.04 adds synthetic checks for private failure messages and failed rule evaluations in app/tests/test_operator_privacy.py. |
| Detection-test scenarios for IDS and firewall-log rules <sub>`ids.dtest-more`</sub> | Not started | Not tested | Not yet |  | Carried over from the previous roadmap. Traffic rules are covered today. |
| Saved-search detections with admin review <sub>`ids.detections`</sub> | Implemented | Verified (staging) | Ready | v1.49 | A staging detection fired once and was not due again within its interval. |

## DNS analysis

`██████████████████░░` **91%** developed · 87% testing & validation · 66% production ready · docs: [dns-zeek-hostlogs.md](dns-zeek-hostlogs.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| DNS transport per host: resolvers, DoT, possible DoH, bypass <sub>`dns.transport`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Unbound query log ingestion <sub>`dns.querylog`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Names for remote addresses from the host's own lookups <sub>`dns.names`</sub> | Implemented | Verified (production) | Ready |  | Catch-up fixed in v1.60. |
| DNS anomaly rule <sub>`dns.anomaly`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Server page DNS card (transport and names with correlation confidence) <sub>`dns.server-card`</sub> | Partially implemented | Partly verified (production) | Not yet |  | Names appear under remote addresses; the dedicated server card is carried over from the previous roadmap. |
| Answer and TTL correlation from Zeek dns.log <sub>`dns.answers`</sub> | Implemented | Automated tests | Not yet | v1.05 | Needs a Zeek sensor. Tests: `test_health_dns.py`. |

Future releases (not counted): Query logs from other resolvers (Pi-hole, BIND, Windows DNS) (`dns.resolvers`).

## Zeek integration

`████████████████████` **100%** developed · 37% testing & validation · 25% production ready · docs: [zeek-sensor.md](zeek-sensor.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Zeek dns, conn, ssl, http and notice JSON ingestion <sub>`zeek.ingest`</sub> | Implemented | Automated tests | Not yet | v1.05 | No sensor runs on the reference deployment. Tests: `test_health_dns.py`, `test_dtest.py`, `test_zeek_retry.py`, `test_dedup.py`. |
| Zeek sensor as a compose profile (pinned zeek 9.0.0, read-only, capture caps) <sub>`zeek.script`</sub> | Implemented | Not tested | Not yet |  | Compose profile with pinned zeek 9.0.0, read-only, capture caps. Not exercised by CI. |
| Proxmox mirror-port helper (host/pve-mirror) <sub>`zeek.mirror`</sub> | Implemented | Not tested | Not yet | v1.05 | Shipped, not active on the reference deployment. |
| Coverage page shows Zeek as awaiting until data arrives <sub>`zeek.coverage`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |

Future releases (not counted): Guided Zeek sensor setup from the UI (`zeek.guided`).

## Threat intelligence

`████████████████████` **100%** developed · 70% testing & validation · 40% production ready · docs: [threat-intel.md](threat-intel.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| ExploitHound Threat Radar fetch (CISA KEV, EPSS, new CVEs) <sub>`ti.radar`</sub> | Implemented | Verified (production) | Ready |  | The dashboard uses fixed status messages for cached and manual fetch failures. Refresh audits record success or failure without exception text. |
| IDS findings that cite exploited CVEs are marked <sub>`ti.ids-cve`</sub> | Implemented | Automated tests | Not yet |  | No IDS finding on the reference deployment has cited a radar CVE yet. Query failures show a warning without backend details or a false zero count. Tests: `test_threatradar.py`. |
| Server software matched against current CVEs <sub>`ti.software`</sub> | Implemented | Automated tests | Not yet |  | Name matching only, no versions. Tests: `test_threatradar.py`. |
| Retrospective threat hunt against indicator lists <sub>`ti.hunt`</sub> | Implemented | Verified (staging) | Ready | v1.45 | Staging: a 7-day hunt over 4 indicators took 12–18 s with matches tied to named devices. |
| Optional address and domain reputation feeds for hunts <sub>`ti.feeds`</sub> | Implemented | Automated tests | Not yet |  | Admins add HTTPS indicator feeds (hunt.py feed_loop: HTTPS only, size-limited, replaced lists marked inactive); used by hunts, never by a finding alone. Tests: `test_hunt.py`. |

Future releases (not counted): Version-aware software matching (`ti.versions`).

## Baseline learning and anomaly detection

`████████████████████` **100%** developed · 100% testing & validation · 100% production ready · docs: [investigation.md](investigation.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Learned hour-of-day baseline for outbound volume; roles and schedules <sub>`bl.learned`</sub> | Implemented | Verified (staging) | Ready | v1.44 | Only the outbound-volume rule has an hour-of-day baseline. |
| Precise exceptions with preview, hit counts and review dates <sub>`bl.exceptions`</sub> | Implemented | Verified (production) | Ready | v1.44 |  |
| This is normal: scope by rule, finding or device; rule scope preselected for varying subjects <sub>`bl.normal`</sub> | Implemented | Verified (production) | Ready | v1.63 |  |
| Acknowledged findings absorb repeats until quiet, unless severity rises <sub>`bl.acked`</sub> | Implemented | Verified (production) | Ready | v1.63 |  |

Future releases (not counted): Learned baselines for the other rules (they use thresholds or novelty today) (`bl.more-rules`).

## Incident management and investigation

`███████████████████░` **95%** developed · 91% testing & validation · 83% production ready · docs: [investigation.md](investigation.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Incidents: related findings grouped with a timeline <sub>`inc.correlation`</sub> | Implemented | Verified (production) | Ready | v1.43 |  |
| Assign, resolve, dismiss and reopen incidents <sub>`inc.workflow`</sub> | Implemented | Verified (production) | Ready | v1.51 |  |
| Plain-English, read-only investigation search <sub>`inc.search`</sub> | Implemented | Verified (staging) | Ready | v1.49 | v1.91 bounds address matching with synthetic IPv4, IPv6, prefix and malformed-input checks. |
| Preview-first AI analysis with pseudonymized evidence <sub>`inc.ai`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Configuration-change evidence page <sub>`inc.config-evidence`</sub> | Implemented | Verified (production) | Ready | v1.42 |  |
| Incident export (report for a ticket or customer) <sub>`inc.export`</sub> | Substantially implemented | Automated tests | Not yet |  | Evidence export as JSON per incident (analyst role, audited). A formatted report for a ticket or customer is not built. Tests: `test_incidents.py`. |

## Alerting and notifications

`████████████████████` **100%** developed · 71% testing & validation · 37% production ready · docs: [alerting.md](alerting.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Pushover notifications <sub>`al.pushover`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Email, SMS, webhook, Slack, Teams, Discord and ntfy <sub>`al.channels`</sub> | Implemented | Automated tests | Not yet | v1.05 | Delivery tested against fakes only. Tests: `test_web.py`, `test_incidents.py`, `test_secretbox.py`. |
| Routing by severity and category, quiet hours, rate limits and dedup per incident <sub>`al.routing`</sub> | Implemented | Partly verified (production) | Not yet | v1.43 | Severity routing and dedup run in production; quiet hours and daily summary are test-only. |
| Maintenance windows mute notifications <sub>`al.maintenance`</sub> | Implemented | Automated tests | Not yet | v1.05 | Tests: `test_web.py`. |
| Approval-gated blocking through m0nitor's own alias <sub>`al.block`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Auto-response in dry-run mode <sub>`al.autoresp-dry`</sub> | Implemented | Verified (production) | Ready | v1.05 | Decisions are logged on the reference deployment. |
| Auto-response enforcing blocks <sub>`al.autoresp-live`</sub> | Implemented | Automated tests | Not yet | v1.05 | Off on the reference deployment. v1.98 adds synthetic tests for failed rule reads, setup recovery and exception privacy. Tests: `test_respond.py`, `test_rendering.py`. |
| Health notifications (off by default) <sub>`al.health`</sub> | Implemented | Automated tests | Not yet |  | health.py raises one alert per failing source check and sends recovery notices when health notifications are enabled (off by default). Tests: `test_health_dns.py`. |

## Wallboards and reporting

`████████████████████` **100%** developed · 62% testing & validation · 50% production ready · docs: [maps.md](maps.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Wallboards for shared screens <sub>`rep.wallboards`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Visual wallboard editor, per-tile settings, rotation, import/export and wall-sized flow map <sub>`rep.wallboard-editor`</sub> | Implemented | Automated tests | Not yet | v1.71 | v1.90 adds a synthetic selector test for authorized board IDs. Layout validation, seeding, editor API, import/export and rotation have automated tests; the editor and flow map were exercised in a browser on the synthetic demo only, not yet on real traffic. Tests: `test_wallboards.py`. |
| One-screen overview that fits any window <sub>`rep.overview`</sub> | Implemented | Verified (production) | Ready | v1.55 |  |
| Daily summary notification <sub>`rep.daily`</sub> | Implemented | Not tested | Not yet | v1.05 | notify.py summary loop. No automated test exercises the daily summary. |

Future releases (not counted): CSV export of tables and findings (`rep.csv`); Scheduled reports (weekly traffic and security summary) (`rep.scheduled`).

## Network exposure analysis

`███████████████░░░░░` **75%** developed · 75% testing & validation · 75% production ready · docs: [alerting.md](alerting.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Unexpected inbound services <sub>`ex.inbound`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Internet-reachable servers (port forwards, 1:1 NAT) marked in threat intel <sub>`ex.published`</sub> | Implemented | Verified (production) | Ready |  |  |
| Newly observed inbound services in What changed? <sub>`ex.new-services`</sub> | Implemented | Verified (production) | Ready | v1.42 |  |
| External exposure checks: certificate expiry for published services (own addresses, opt-in) <sub>`ex.certs`</sub> | Not started | Not tested | Not yet |  | Carried over from the previous roadmap. |

Future releases (not counted): Opt-in check of open ports on your own published addresses (`ex.ports`).

## Performance and scalability

`███████████████████░` **95%** developed · 87% testing & validation · 66% production ready · docs: [performance-benchmarks.md](performance-benchmarks.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| End-to-end pipeline benchmark: no loss up to 48,207 flows/s <sub>`perf.pipeline`</sub> | Implemented | Verified (lab) | Ready | v1.59 | Isolated bench stack, synthetic NetFlow v9; generator-bound. v1.97 adds synthetic report permission and replacement tests. |
| Capacity planner from the server's own measurements <sub>`perf.capacity`</sub> | Implemented | Verified (production) | Ready | v1.28 | v1.99 tests private host snapshots and file replacement in scripts/test_output_permissions.py. No live validation of this change. |
| Overview and Countries load in seconds (per-IP caches, bounded scans) <sub>`perf.overview`</sub> | Implemented | Verified (production) | Ready | v1.60 |  |
| Interactive ClickHouse queries ahead of background work <sub>`perf.priority`</sub> | Implemented | Verified (production) | Ready | v1.60 |  |
| Detector keeps its schedule when ClickHouse queries time out <sub>`perf.detector`</sub> | Substantially implemented | Partly verified (production) | Not yet | v1.63 | The new-destination rule was fixed in v1.63; a run can still stall behind slow queries. |
| Background loops (detector, ingest, health, SNMP, Zeek) recover from database errors <sub>`perf.loop-recovery`</sub> | Implemented | Automated tests | Not yet | v1.64 | Each background loop runs under a supervisor that restarts it with capped backoff, and error-state writes can no longer end a loop. healthz lists restarted loops. Tests simulate a locked database; recovery from a real storage stall is not yet observed. Tests: `test_supervise.py`. |

Verification tasks: Measured CPU/RAM sizing above 500 flows/s on target hardware (`perf.large`) — Not started.

Future releases (not counted): Several collectors or ClickHouse shards for large sites (`perf.scale-out`).

## Privacy and security hardening

`████████████████████` **100%** developed · 84% testing & validation · 69% production ready · docs: [privacy-hardening.md](privacy-hardening.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Secrets sealed at rest (AES-256-GCM) <sub>`sec.secrets`</sub> | Implemented | Verified (production) | Ready | v1.26 | v1.90 tests decryption log privacy and truncated records. v1.91 adds synthetic checks for managed paths, atomic replacement, write failures and deletion. v1.92 tests allowed credential names, site-only deletion and replacement boundaries. v1.93 checks normalized destinations and symlink replacement. No new production validation. |
| TOTP 2FA, optional or required; single use under concurrency <sub>`sec.mfa`</sub> | Implemented | Verified (production) | Ready | v1.40 |  |
| Viewer, analyst and admin roles <sub>`sec.roles`</sub> | Implemented | Automated tests | Not yet | v1.05 | One admin account on the reference deployment. Tests: `test_web_roles.py`, `test_access.py`. |
| Per-user firewall restrictions on every page and API <sub>`sec.site-restrict`</sub> | Implemented | Automated tests | Not yet | v1.53 | Tests: `test_access.py`. |
| Append-only audit log <sub>`sec.audit`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| CSRF protection, escaping and TLS front end <sub>`sec.web`</sub> | Implemented | Verified (production) | Ready | v1.05 | v1.94 adds synthetic regression tests for report intervals, incident links and search previews. v1.95 covers saved detection, wallboard and finding identifiers and search query encoding. v1.96 covers block actions and detection review output. v2.01 adds synthetic dashboard error privacy tests for filters, data queries, policy fallbacks, AI and health panels. v2.02 adds synthetic tests for inventory edits, firewall imports, interface suggestions and capacity errors. v2.03 adds synthetic tests for change comparisons, onboarding, firewall permissions and auto-response redirects. v2.08 tests login and triage return paths, including stored two-factor destinations. v2.09 tests error privacy for search and firewall actions. v2.11 checks device return paths and keeps SNMP details out of URLs. v2.12 covers incident filters, inventory fragments, cancellation and action redirects. v2.13 tests message destinations, search encoding, resolver privacy and finite hardware values. Prior validation does not cover these changes. |
| AI requests pseudonymize internal addresses; preview before sending <sub>`sec.ai-privacy`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Patched third-party images <sub>`sec.images`</sub> | Implemented | Verified (production) | Ready | v1.25 |  |
| Encrypted backup of data and secrets <sub>`sec.backup`</sub> | Implemented | Verified (production) | Ready | v1.27 |  |
| Secret scanning, push protection and dependency advisories <sub>`sec.repo`</sub> | Implemented | Verified (ci) | Ready | v1.26 | Dependency submission passed on main after #62. v2.10 verifies the CI scanner wheel hashes and adds its own lock to the PyPI and OSV checks. Offline tests cover installation and audit coverage. |
| Static analysis, dependency, container, shell and workflow scanners in CI (CodeQL, Semgrep, Bandit, OSV-Scanner, Trivy, ShellCheck, zizmor, actionlint) with an SBOM <sub>`sec.scanning`</sub> | Implemented | Verified (ci) | Ready | v1.75 | First CI run on pull request #27: every scanner executed and passed (Semgrep 239 rules on 204 files, CodeQL 0 alerts, SBOM uploaded); reviewed exceptions in docs/security-scanning.md. |
| Weekly audit report, test coverage with floors, and a code quality ratchet (complexity, size, duplication, silent exception handlers, mypy, dead code) <sub>`sec.quality-audit`</sub> | Implemented | Automated tests | Not yet | v1.78 | Scripts are unit-tested and the baselines were measured locally (coverage 70.5 %, 167 complex functions, 63 mypy errors); the workflows have not yet run in CI. Tests: `test_quality_metrics.py`. |
| Abuse list: repeated blocked scanners and attackers from findings, with dated reasons, review, export and a firewall feed <sub>`sec.abuse-list`</sub> | Implemented | Automated tests | Not yet | v1.80 | Unit and web tests; a dry run on a production database copy (read-only ClickHouse) listed about 10,600 addresses and held back about 1,200 in under 5 s. The OPNsense URL Table alias has not been tested against the feed yet. Tests: `test_abuse.py`. |

Verification tasks: Independent security review (`sec.review`) — Not started.

Future releases (not counted): Single sign-on (OIDC) (`sec.sso`).

## External integrations

`████████████████████` **100%** developed · 50% testing & validation · 0% production ready · docs: [api.md](api.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Outbound webhook carrying findings and incidents as JSON <sub>`int.webhook`</sub> | Implemented | Automated tests | Not yet |  | Delivery tested against a fake receiver; the reference deployment uses Pushover. Tests: `test_incidents.py`. |

Future releases (not counted): Import firewalls and sites from an OPNsense fleet manager (`int.fleet-sites`); Monitoring health and findings exported to a fleet manager's view (`int.fleet-health`); Incidents create or update tickets in a ticketing / PSA system (`int.tickets`); Device identities linked to assets in an IT documentation system (`int.assets`); Read-only API tokens for other systems (`int.api-tokens`).

## Installation and upgrades

`████████████████░░░░` **80%** developed · 80% testing & validation · 80% production ready · docs: [install.md](install.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Documented install, upgrade, rollback, backup, restore and uninstall <sub>`inst.manual`</sub> | Implemented | Verified (production) | Ready | v1.05 | The reference deployment was built with these steps. |
| Demo stack with synthetic data <sub>`inst.demo`</sub> | Implemented | Verified (lab) | Ready |  | v1.97 tests demo credential permissions, reuse and log privacy with temporary files. No new live validation. |
| Backward-compatible schema migrations (v5 → v13 kept every row) <sub>`inst.migrations`</sub> | Implemented | Verified (production) | Ready | v1.50 |  |
| Version, changelog, image tag and release tag kept consistent by tests <sub>`inst.versioning`</sub> | Implemented | Verified (ci) | Ready | v1.05 |  |
| Installer script for a fresh host <sub>`inst.installer`</sub> | Not started | Not tested | Not yet |  | Carried over from the previous roadmap. |

Verification tasks: Restore drill on a fresh VM (`inst.restore-drill`) — Not started.

Future releases (not counted): Published release images (`inst.images`).

## User interface and experience

`███████████████████░` **97%** developed · 86% testing & validation · 66% production ready · docs: [README.md](README.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Light and dark mode <sub>`ui.themes`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Phone layout <sub>`ui.mobile`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Eight-entry navigation and multi-firewall picker <sub>`ui.nav`</sub> | Implemented | Verified (production) | Ready | v1.41 |  |
| Loading indicators on slow panels <sub>`ui.loading`</sub> | Implemented | Verified (production) | Ready | v1.61 |  |
| Missing firewall privilege named on every 403 <sub>`ui.permissions`</sub> | Implemented | Verified (production) | Ready | v1.41 |  |
| Coverage page: which telemetry arrives and what each view can see <sub>`ui.coverage`</sub> | Implemented | Verified (production) | Ready | v1.05 |  |
| Per-firewall onboarding test <sub>`ui.onboarding`</sub> | Implemented | Automated tests | Not yet | v1.59 | Tests: `test_onboarding.py`. |
| Every page labels devices by identity rather than address <sub>`ui.identity-labels`</sub> | Substantially implemented | Partly verified (production) | Not yet | v1.41 | New pages and findings use the identity; older pages still show the address label. |
| Settings → About: version, license and the Security & Code Quality practices, with links to the security policy and live checks <sub>`ui.about`</sub> | Implemented | Automated tests | Not yet | v1.78 | Static text and links only; no scores or scan results. Not yet deployed. Tests: `test_web.py`. |

Verification tasks: Accessibility review (keyboard, contrast, screen readers) (`ui.a11y`) — Not started.

## Testing and production readiness

`████████████████████` **100%** developed · 100% testing & validation · 100% production ready · docs: [field-validation.md](field-validation.md)

| Item | Implementation | Testing | Ready | Since | Notes |
|---|---|---|---|---|---|
| Synthetic test suite in CI (no firewall, ClickHouse or network) <sub>`test.unit`</sub> | Implemented | Verified (ci) | Ready | v1.05 |  |
| Lint and secret scan on every push and pull request <sub>`test.lint`</sub> | Implemented | Verified (ci) | Ready | v1.05 |  |
| Running on a reference deployment (OPNsense) <sub>`test.reference`</sub> | Implemented | Verified (production) | Ready | v1.05 | Since 2026-10-29. |
| Development status recalculated on every push; feature commits reconciled with the roadmap <sub>`test.dev-status`</sub> | Implemented | Verified (ci) | Ready | v1.63 |  |

Verification tasks: A second vendor verified on hardware (`test.second-vendor`) — Not started, blocked by: No pfSense or FortiGate hardware available to the project.; 1.0 release criteria: installer, restore drill, second vendor verified (`test.v1`) — Not started.

Future releases (not counted): Browser end-to-end tests against the demo (`test.e2e`).

## Verification and release tasks

Checks rather than features: their outcome is recorded in each feature's testing field and in the vendor matrix, so they are not counted again.

| Task | Release | Progress | Notes |
|---|---|---|---|
| pfSense real-device validation (softflowd capture mode, UDP filterlog, REST blocking) <sub>`ven.pfsense`</sub> | Current release | Not started (blocked) | Blocked by: No pfSense hardware available to the project. Parser and capture-mode logic are fixture-tested. |
| FortiGate real-device validation (NetFlow v9/IPFIX per interface, key=value syslog) <sub>`ven.fortigate`</sub> | Current release | Not started (blocked) | Blocked by: No FortiGate hardware available to the project. Parser and routed NAT attribution are fixture-tested. |
| Real-device validation of the remaining 17 PARTIAL families <sub>`ven.others`</sub> | Current release | Not started | Needs a report from a real device following the field validation procedure. |
| Aruba, Omada and generic devices on real hardware <sub>`ven.generic`</sub> | Current release | Not started | Generic flows, SNMP and syslog storage only. |
| Measured CPU/RAM sizing above 500 flows/s on target hardware <sub>`perf.large`</sub> | Future release | Not started | Storage is calculated; CPU and RAM above that are not measured. |
| Independent security review <sub>`sec.review`</sub> | Current release | Not started |  |
| Restore drill on a fresh VM <sub>`inst.restore-drill`</sub> | Current release | Not started | Carried over from the previous roadmap. |
| Accessibility review (keyboard, contrast, screen readers) <sub>`ui.a11y`</sub> | Future release | Not started |  |
| A second vendor verified on hardware <sub>`test.second-vendor`</sub> | Current release | Not started (blocked) | Blocked by: No pfSense or FortiGate hardware available to the project. |
| 1.0 release criteria: installer, restore drill, second vendor verified <sub>`test.v1`</sub> | Current release | Not started | m0nitor stays pre-release until these are met. |

## Updating the roadmap

1. Change the item in [`docs/roadmap.json`](roadmap.json) in the same commit as the work: `implementation`, `testing` (with `tests` or `evidence`), `readiness`, `release`, `since` and `note`. Add new items with a stable id (`area.name`) and do not add a second item for a feature that already has one.
2. Run `python3 scripts/dev_status.py` and commit the regenerated files with it. CI (`lint`) fails when they are out of date or a claim lacks its evidence.
3. **Reconciliation:** every feature commit (subject `vX.YY: …` or `feat…`) must either change `docs/roadmap.json` or carry a trailer `Roadmap: <item id>[, <item id>]` (or `Roadmap: none — <reason>`). CI checks this for every pull request and push ([dev-status workflow](../.github/workflows/dev-status.yml)).
4. A vendor moves to verified only through the [field validation](field-validation.md) procedure: change its profile in `app/netmon/vendors.py` and its `real_device` entry in the roadmap together (CI checks that they agree).
