# m0nitor roadmap

<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->

Not commitments; planned items are ordered roughly by value within each category. m0nitor is **pre-release**: it runs in production on the maintainer's network, there is no installer yet and interfaces may change between versions.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="dev-status-dark.svg">
  <img src="dev-status.svg" alt="Development status: 54% complete, 88 of 161 roadmap items verified complete" width="880">
</picture>

**54% complete**: 88 of 161 roadmap items verified complete (v1.63, roadmap as of 2026-11-30).

Complete **88** · Awaiting verification **30** · Partial **6** · In progress **0** · Planned **34** · Blocked **3** · Deferred **3**

Related: [vendor compatibility matrix](vendor-compatibility.md) · [field validation](field-validation.md) · [changelog](../CHANGELOG.md) · [investigation program record](improvement-plan.md) · machine-readable: [roadmap.json](roadmap.json), [dev-status.json](dev-status.json)

## How status is decided

| Status | Meaning |
|---|---|
| **Complete** | Built **and verified**: in use on the reference deployment, checked against its real data on staging, or measured in a lab. Test, CI and documentation tooling may be verified by CI alone. |
| **Awaiting verification** | Built and covered by automated tests with synthetic data, but not yet checked on real traffic or hardware. |
| **Partial** | Part of it works and is verified; the rest is missing or unverified (the note says which). |
| **In progress** | Being built now. |
| **Planned** | Accepted, not started. |
| **Blocked** | Cannot proceed until the named dependency is resolved. |
| **Deferred** | Deliberately postponed; not counted in the percentage. |

Only **Complete** counts towards completion: percent = complete ÷ (all items − deferred), rounded down. A vendor parser that passes its synthetic tests is *Awaiting verification*, never *Complete*: see the [vendor compatibility matrix](vendor-compatibility.md).

Evidence: `production` = in use on the reference deployment (OPNsense); `staging` = checked on a staging copy against the reference deployment's real data; `lab` = measured in an isolated lab or benchmark stack; `ci` = automated tests with synthetic data only; `none` = no evidence yet.

## Progress by category

| Category | Progress | Complete | Awaiting | Partial | Planned | Blocked | Deferred |
|---|---|---|---|---|---|---|---|
| [NetFlow, IPFIX and sFlow collection](#netflow-ipfix-and-sflow-collection) | `███░░░░░░░` 37% | 3/8 | 5 | 0 | 0 | 0 | 0 |
| [Syslog collection and normalization](#syslog-collection-and-normalization) | `████░░░░░░` 44% | 4/9 | 3 | 0 | 2 | 0 | 0 |
| [SNMP monitoring](#snmp-monitoring) | `███░░░░░░░` 33% | 2/6 | 2 | 0 | 2 | 0 | 0 |
| [Device discovery and inventory](#device-discovery-and-inventory) | `█████░░░░░` 55% | 5/9 | 2 | 0 | 2 | 0 | 0 |
| [Firewall and network vendor compatibility](#firewall-and-network-vendor-compatibility) | `███░░░░░░░` 37% | 3/8 | 1 | 0 | 2 | 2 | 1 |
| [Traffic analysis](#traffic-analysis) | `███████░░░` 77% | 7/9 | 1 | 1 | 0 | 0 | 0 |
| [NAT attribution](#nat-attribution) | `██████░░░░` 60% | 3/5 | 2 | 0 | 0 | 0 | 0 |
| [Geographic mapping](#geographic-mapping) | `██████████` 100% | 5/5 | 0 | 0 | 0 | 0 | 1 |
| [IDS and security detection](#ids-and-security-detection) | `███████░░░` 75% | 6/8 | 0 | 1 | 1 | 0 | 0 |
| [DNS analysis](#dns-analysis) | `█████░░░░░` 57% | 4/7 | 1 | 1 | 1 | 0 | 0 |
| [Zeek integration](#zeek-integration) | `██░░░░░░░░` 20% | 1/5 | 3 | 0 | 1 | 0 | 0 |
| [Threat intelligence](#threat-intelligence) | `███░░░░░░░` 33% | 2/6 | 2 | 0 | 2 | 0 | 0 |
| [Baseline learning and anomaly detection](#baseline-learning-and-anomaly-detection) | `████████░░` 80% | 4/5 | 0 | 0 | 1 | 0 | 0 |
| [Incident management and investigation](#incident-management-and-investigation) | `████████░░` 83% | 5/6 | 0 | 0 | 1 | 0 | 0 |
| [Alerting and notifications](#alerting-and-notifications) | `███░░░░░░░` 37% | 3/8 | 3 | 1 | 1 | 0 | 0 |
| [Wallboards and reporting](#wallboards-and-reporting) | `████░░░░░░` 40% | 2/5 | 1 | 0 | 2 | 0 | 0 |
| [Network exposure analysis](#network-exposure-analysis) | `██████░░░░` 60% | 3/5 | 0 | 0 | 2 | 0 | 0 |
| [Performance and scalability](#performance-and-scalability) | `██████░░░░` 66% | 4/6 | 0 | 1 | 1 | 0 | 1 |
| [Privacy and security hardening](#privacy-and-security-hardening) | `██████░░░░` 66% | 8/12 | 2 | 0 | 2 | 0 | 0 |
| [External integrations](#external-integrations) | `░░░░░░░░░░` 0% | 0/6 | 1 | 0 | 5 | 0 | 0 |
| [Installation and upgrades](#installation-and-upgrades) | `█████░░░░░` 57% | 4/7 | 0 | 0 | 3 | 0 | 0 |
| [User interface and experience](#user-interface-and-experience) | `██████░░░░` 66% | 6/9 | 1 | 1 | 1 | 0 | 0 |
| [Testing and production readiness](#testing-and-production-readiness) | `█████░░░░░` 57% | 4/7 | 0 | 0 | 2 | 1 | 0 |
| **Overall** | `█████░░░░░` **54%** | **88/161** | 30 | 6 | 34 | 3 | 3 |

## Blocked and next to verify

- **Blocked** — pfSense real-device validation (softflowd capture mode, UDP filterlog, REST blocking) (`ven.pfsense`): No pfSense hardware available to the project.
- **Blocked** — FortiGate real-device validation (NetFlow v9/IPFIX per interface, key=value syslog) (`ven.fortigate`): No FortiGate hardware available to the project.
- **Blocked** — A second vendor verified on hardware (`test.second-vendor`): No pfSense or FortiGate hardware available to the project.
- **Awaiting verification** — 30 items are built and tested but not yet checked on real traffic; the biggest groups are vendor parsers ([field validation](field-validation.md)), optional notification channels and the Zeek sensor.

## NetFlow, IPFIX and sFlow collection

`███████░░░░░░░░░░░░░` **37%** — 3 of 8 verified complete · docs: [architecture.md](architecture.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Akvorado pipeline: inlet, Kafka, outlet and ClickHouse flow storage <sub>`col.pipeline`</sub> | Complete | production | v1.05 | Runs on the reference deployment since 2026-10-29. |
| NetFlow v9 from OPNsense (WAN and LAN, per host after NAT) <sub>`col.netflow-v9`</sub> | Complete | production | v1.05 | The reference deployment's only flow source. |
| NetFlow v5 <sub>`col.netflow-v5`</sub> | Awaiting verification | ci | v1.05 | Decoded by Akvorado; flowdiag decoder tests are synthetic. No v5 exporter has been checked. |
| IPFIX on 2055 and 4739 <sub>`col.ipfix`</sub> | Awaiting verification | ci | v1.05 | Synthetic decoder tests only; no IPFIX exporter has been checked. |
| sFlow v5 on 6343 <sub>`col.sflow`</sub> | Awaiting verification | ci | v1.05 | Synthetic decoder tests only; no sFlow agent has been checked. |
| Export check: templates, sequence gaps, duplicates, clock drift and sampling (flowdiag --record) <sub>`col.flowdiag`</sub> | Awaiting verification | ci | v1.59 | Tested on synthetic packets; the recorded export check has not been published for a real exporter. |
| Collector ports open only to registered device addresses <sub>`col.host-acl`</sub> | Complete | production |  | Host firewall rendered from the configured sites (netmon-apply-sites). |
| Several firewalls and sites in one installation <sub>`col.multi-site`</sub> | Awaiting verification | ci | v1.41 | Tests and the demo use several sites; the reference deployment has one firewall. |

## Syslog collection and normalization

`████████░░░░░░░░░░░░` **44%** — 4 of 9 verified complete · docs: [vendors.md](vendors.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Remote syslog over UDP and TCP on 5514 (rsyslog, per-source rate limits) <sub>`sys.ingest`</sub> | Complete | production | v1.05 |  |
| OPNsense filterlog: allow/deny decisions, rule, interface and direction <sub>`sys.filterlog`</sub> | Complete | production | v1.05 |  |
| Suricata EVE alerts <sub>`sys.suricata`</sub> | Complete | production | v1.05 |  |
| OPNsense audit, VPN and gateway events <sub>`sys.opnsense-events`</sub> | Complete | production | v1.05 | Configuration changes feed What changed?. |
| Vendor parsers for 17 more firewall families, normalized to common categories <sub>`sys.vendor-parsers`</sub> | Awaiting verification | ci | v1.14 | Synthetic fixtures from documented formats. See the vendor compatibility matrix. |
| Generic syslog stored and categorized by keyword (no firewall decisions) <sub>`sys.generic`</sub> | Awaiting verification | ci | v1.14 | No generic device sends to the reference deployment. |
| Server authentication logs (sshd, sudo, su) <sub>`sys.host-auth`</sub> | Awaiting verification | ci |  |  |
| Authentication events view <sub>`sys.auth-view`</sub> | Planned | none |  | Carried over from the previous roadmap. Configuration changes already have their own evidence page. |
| TLS syslog (RFC 5425) on the monitor <sub>`sys.tls`</sub> | Planned | none |  | Devices can send it; the monitor does not accept it yet. |

## SNMP monitoring

`██████░░░░░░░░░░░░░░` **33%** — 2 of 6 verified complete · docs: [firewall-resource-requirements.md](firewall-resource-requirements.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Interface counters over SNMP v2c from OPNsense <sub>`snmp.counters`</sub> | Complete | production | v1.05 | Checked against the firewall on 2026-10-29. |
| SNMPv3 (auth and privacy) with sealed secrets <sub>`snmp.v3`</sub> | Awaiting verification | ci |  |  |
| Firewall CPU, memory and state-table discovery for the capacity planner <sub>`snmp.resources`</sub> | Complete | production | v1.28 |  |
| SNMP polling of other vendors' devices <sub>`snmp.multivendor`</sub> | Awaiting verification | ci | v1.14 |  |
| Interface errors and utilization thresholds as findings <sub>`snmp.interface-alerts`</sub> | Planned | none |  |  |
| Optional LibreNMS adapter for interface counters <sub>`snmp.librenms`</sub> | Planned | none |  | Carried over from the previous roadmap. |

## Device discovery and inventory

`███████████░░░░░░░░░` **55%** — 5 of 9 verified complete · docs: [devices.md](devices.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Discovery from traffic and the firewall's ARP table <sub>`disc.arp`</sub> | Complete | production | v1.05 |  |
| IPv6 neighbour table and DHCP leases as identity evidence <sub>`disc.ndp-dhcp`</sub> | Awaiting verification | ci | v1.41 | Needs two optional API privileges that the reference deployment has not granted. |
| Persistent device identity across address changes <sub>`disc.identity`</sub> | Complete | production | v1.41 |  |
| Identity review: merge, separate, undo and rename with audit <sub>`disc.identity-review`</sub> | Complete | staging | v1.41 | Staging run on real ARP data: no false suggestions. |
| Device type and vendor classification <sub>`disc.types`</sub> | Complete | production | v1.05 |  |
| Inventory names, expected devices and owners <sub>`disc.inventory`</sub> | Complete | production | v1.05 |  |
| Settings → Devices: additional routers and switches with supported / configured / receiving per protocol <sub>`disc.devices`</sub> | Awaiting verification | ci | v1.14 | Only the site firewall sends to the reference deployment; additional devices are shown in the demo. |
| Inventory names follow the device identity, not the address <sub>`disc.inventory-identity`</sub> | Planned | none |  | Names are still stored per address. |
| Optional NetBox adapter for inventory and prefixes <sub>`disc.netbox`</sub> | Planned | none |  | Carried over from the previous roadmap. |

## Firewall and network vendor compatibility

`███████░░░░░░░░░░░░░` **37%** — 3 of 8 verified complete · docs: [vendor-compatibility.md](vendor-compatibility.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| OPNsense 26.x: flows, logs, IDS, DNS, API inventory, GeoIP policy and blocking <sub>`ven.opnsense`</sub> | Complete | production | v1.05 | The VERIFIED profile. |
| 24 device profiles with a generated compatibility table kept in sync by tests <sub>`ven.profiles`</sub> | Complete | ci | v1.14 |  |
| pfSense real-device validation (softflowd capture mode, UDP filterlog, REST blocking) <sub>`ven.pfsense`</sub> | Blocked | none |  | Blocked by: No pfSense hardware available to the project. Parser and capture-mode logic are fixture-tested. |
| FortiGate real-device validation (NetFlow v9/IPFIX per interface, key=value syslog) <sub>`ven.fortigate`</sub> | Blocked | none |  | Blocked by: No FortiGate hardware available to the project. Parser and routed NAT attribution are fixture-tested. |
| Real-device validation of the remaining 17 PARTIAL families <sub>`ven.others`</sub> | Planned | none |  | Needs a report from a real device following the field validation procedure. |
| Aruba, Omada and generic devices on real hardware <sub>`ven.generic`</sub> | Planned | none |  | Generic flows, SNMP and syslog storage only. |
| Approval-gated blocking on pfSense (REST API package) <sub>`ven.pfsense-block`</sub> | Awaiting verification | ci | v1.14 | Tested against a fake firewall only. |
| Blocking adapters for other vendors <sub>`ven.enforcement`</sub> | Deferred | none |  | Every other vendor stays monitoring-only until its monitoring path is verified on hardware. |
| Field validation procedure and result template <sub>`ven.field-procedure`</sub> | Complete | ci | v1.59 | docs/field-validation.md. |

## Traffic analysis

`███████████████░░░░░` **77%** — 7 of 9 verified complete · docs: [maps.md](maps.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Per-server bandwidth and history <sub>`tr.servers`</sub> | Complete | production | v1.05 |  |
| Connections with direction, protocol, port, country and organization filters <sub>`tr.connections`</sub> | Complete | production | v1.05 |  |
| Countries and organizations (ASN) views <sub>`tr.countries`</sub> | Complete | production | v1.05 |  |
| Advanced flow explorer (Akvorado console) <sub>`tr.explorer`</sub> | Complete | production | v1.05 |  |
| What changed? period comparisons in each firewall's time zone <sub>`tr.what-changed`</sub> | Complete | production | v1.42 |  |
| Application dependency map with outage impact <sub>`tr.apps`</sub> | Complete | staging | v1.47 | Staging on real data: 22 dependencies over 7 days in 0.6 s. No applications defined on the reference deployment yet. |
| Segmentation policies checked against observed traffic <sub>`tr.segments`</sub> | Complete | staging | v1.46 | Staging on real data flagged a development port used from VPN clients. |
| LAN-to-LAN traffic that does not cross the firewall <sub>`tr.lan-lan`</sub> | Partial | none | v1.05 | Only with the optional Zeek sensor on a mirror port. |
| IPv6 parity in every traffic view <sub>`tr.ipv6`</sub> | Awaiting verification | ci | v1.05 | IPv6 addresses are handled in code and tests; the reference network carries little IPv6. |

## NAT attribution

`████████████░░░░░░░░` **60%** — 3 of 5 verified complete · docs: [nat-attribution.md](nat-attribution.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Shared outbound NAT attributed to LAN hosts from the return path, with confidence tiers <sub>`nat.return-path`</sub> | Complete | production | v1.05 | Manual two-host upload check on OPNsense: both hosts high, sum equals WAN egress. |
| 1:1 NAT and port-forward mapping <sub>`nat.one-to-one`</sub> | Complete | production | v1.05 |  |
| Unanswered connections, asymmetric routing, duplicates and export loss handled without over-attribution <sub>`nat.honest`</sub> | Complete | ci | v1.59 | Scenario tests against a real ClickHouse in CI. |
| wan_only tier for capture-mode exporters (no LAN side) <sub>`nat.wan-only`</sub> | Awaiting verification | ci | v1.59 | Needs a pfSense softflowd run. |
| In-app guided NAT validation <sub>`nat.guided`</sub> | Awaiting verification | ci | v1.59 | Not yet run on the reference deployment. |

## Geographic mapping

`████████████████████` **100%** — 5 of 5 verified complete · docs: [geoip.md](geoip.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Country and ASN lookup (IPinfo) <sub>`geo.country-asn`</sub> | Complete | production | v1.05 |  |
| City-level placement (DB-IP) <sub>`geo.city`</sub> | Complete | production | v1.05 |  |
| World map: arcs, zoom, tooltips with WAN address or alias, LAN hosts and reverse DNS <sub>`geo.map`</sub> | Complete | production | v1.05 |  |
| Live GeoIP policy from OPNsense: policy vs. enforcement <sub>`geo.policy`</sub> | Complete | production | v1.05 |  |
| Logged blocks by country over 7 days <sub>`geo.blocks`</sub> | Complete | production | v1.61 |  |
| GeoIP policy read from other vendors <sub>`geo.policy-vendors`</sub> | Deferred | none |  | Waits for real-device validation of those vendors. |

## IDS and security detection

`███████████████░░░░░` **75%** — 6 of 8 verified complete · docs: [alerting.md](alerting.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Suricata IDS alerts as findings <sub>`ids.suricata`</sub> | Complete | production | v1.05 |  |
| Flow rules: new country or network, outbound volume, unexpected inbound, fan-out, beaconing <sub>`ids.flow-rules`</sub> | Complete | production | v1.05 |  |
| Blocked-traffic patterns from firewall logs <sub>`ids.fw-rules`</sub> | Complete | production | v1.05 |  |
| Every finding carries evidence, query, baseline, alternatives and next steps <sub>`ids.explainable`</sub> | Complete | production | v1.05 |  |
| Rules over device events: VPN, interface, routing, HA, configuration, failed logins <sub>`ids.device-events`</sub> | Partial | ci | v1.14 | OPNsense events verified; other vendors' events fixture-only. |
| Detection tests on synthetic data and rule-change replay <sub>`ids.dtest`</sub> | Complete | staging | v1.50 | All six scenarios ran through the real rules on real ClickHouse. |
| Detection-test scenarios for IDS and firewall-log rules <sub>`ids.dtest-more`</sub> | Planned | none |  | Carried over from the previous roadmap. Traffic rules are covered today. |
| Saved-search detections with admin review <sub>`ids.detections`</sub> | Complete | staging | v1.49 | A staging detection fired once and was not due again within its interval. |

## DNS analysis

`███████████░░░░░░░░░` **57%** — 4 of 7 verified complete · docs: [dns-zeek-hostlogs.md](dns-zeek-hostlogs.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| DNS transport per host: resolvers, DoT, possible DoH, bypass <sub>`dns.transport`</sub> | Complete | production | v1.05 |  |
| Unbound query log ingestion <sub>`dns.querylog`</sub> | Complete | production | v1.05 |  |
| Names for remote addresses from the host's own lookups <sub>`dns.names`</sub> | Complete | production |  | Catch-up fixed in v1.60. |
| DNS anomaly rule <sub>`dns.anomaly`</sub> | Complete | production | v1.05 |  |
| Server page DNS card (transport and names with correlation confidence) <sub>`dns.server-card`</sub> | Partial | production |  | Names appear under remote addresses; the dedicated server card is carried over from the previous roadmap. |
| Answer and TTL correlation from Zeek dns.log <sub>`dns.answers`</sub> | Awaiting verification | ci | v1.05 | Needs a Zeek sensor. |
| Query logs from other resolvers (Pi-hole, BIND, Windows DNS) <sub>`dns.resolvers`</sub> | Planned | none |  |  |

## Zeek integration

`████░░░░░░░░░░░░░░░░` **20%** — 1 of 5 verified complete · docs: [zeek-sensor.md](zeek-sensor.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Zeek dns, conn, ssl, http and notice JSON ingestion <sub>`zeek.ingest`</sub> | Awaiting verification | ci | v1.05 | No sensor runs on the reference deployment. |
| Zeek sensor as a compose profile (pinned zeek 9.0.0, read-only, capture caps) <sub>`zeek.script`</sub> | Awaiting verification | ci |  |  |
| Proxmox mirror-port helper (host/pve-mirror) <sub>`zeek.mirror`</sub> | Awaiting verification | none | v1.05 | Shipped, not active on the reference deployment. |
| Coverage page shows Zeek as awaiting until data arrives <sub>`zeek.coverage`</sub> | Complete | production | v1.05 |  |
| Guided Zeek sensor setup from the UI <sub>`zeek.guided`</sub> | Planned | none |  |  |

## Threat intelligence

`██████░░░░░░░░░░░░░░` **33%** — 2 of 6 verified complete · docs: [threat-intel.md](threat-intel.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| ExploitHound Threat Radar fetch (CISA KEV, EPSS, new CVEs) <sub>`ti.radar`</sub> | Complete | production |  |  |
| IDS findings that cite exploited CVEs are marked <sub>`ti.ids-cve`</sub> | Awaiting verification | ci |  | No IDS finding on the reference deployment has cited a radar CVE yet. |
| Server software matched against current CVEs <sub>`ti.software`</sub> | Awaiting verification | ci |  | Name matching only, no versions. |
| Retrospective threat hunt against indicator lists <sub>`ti.hunt`</sub> | Complete | staging | v1.45 | Staging: a 7-day hunt over 4 indicators took 12–18 s with matches tied to named devices. |
| Version-aware software matching <sub>`ti.versions`</sub> | Planned | none |  |  |
| Optional address and domain reputation feeds for hunts <sub>`ti.feeds`</sub> | Planned | none |  | Enrichment only; no finding may depend on a feed alone. |

## Baseline learning and anomaly detection

`████████████████░░░░` **80%** — 4 of 5 verified complete · docs: [investigation.md](investigation.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Learned hour-of-day baseline for outbound volume; roles and schedules <sub>`bl.learned`</sub> | Complete | staging | v1.44 | Only the outbound-volume rule has an hour-of-day baseline. |
| Precise exceptions with preview, hit counts and review dates <sub>`bl.exceptions`</sub> | Complete | production | v1.44 |  |
| This is normal: scope by rule, finding or device; rule scope preselected for varying subjects <sub>`bl.normal`</sub> | Complete | production | v1.63 |  |
| Acknowledged findings absorb repeats until quiet, unless severity rises <sub>`bl.acked`</sub> | Complete | production | v1.63 |  |
| Learned baselines for the other rules (they use thresholds or novelty today) <sub>`bl.more-rules`</sub> | Planned | none |  |  |

## Incident management and investigation

`████████████████░░░░` **83%** — 5 of 6 verified complete · docs: [investigation.md](investigation.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Incidents: related findings grouped with a timeline <sub>`inc.correlation`</sub> | Complete | production | v1.43 |  |
| Assign, resolve, dismiss and reopen incidents <sub>`inc.workflow`</sub> | Complete | production | v1.51 |  |
| Plain-English, read-only investigation search <sub>`inc.search`</sub> | Complete | staging | v1.49 |  |
| Preview-first AI analysis with pseudonymized evidence <sub>`inc.ai`</sub> | Complete | production | v1.05 |  |
| Configuration-change evidence page <sub>`inc.config-evidence`</sub> | Complete | production | v1.42 |  |
| Incident export (report for a ticket or customer) <sub>`inc.export`</sub> | Planned | none |  |  |

## Alerting and notifications

`███████░░░░░░░░░░░░░` **37%** — 3 of 8 verified complete · docs: [alerting.md](alerting.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Pushover notifications <sub>`al.pushover`</sub> | Complete | production | v1.05 |  |
| Email, SMS, webhook, Slack, Teams, Discord and ntfy <sub>`al.channels`</sub> | Awaiting verification | ci | v1.05 | Delivery tested against fakes only. |
| Routing by severity and category, quiet hours, rate limits and dedup per incident <sub>`al.routing`</sub> | Partial | production | v1.43 | Severity routing and dedup run in production; quiet hours and daily summary are test-only. |
| Maintenance windows mute notifications <sub>`al.maintenance`</sub> | Awaiting verification | ci | v1.05 |  |
| Approval-gated blocking through m0nitor's own alias <sub>`al.block`</sub> | Complete | production | v1.05 |  |
| Auto-response in dry-run mode <sub>`al.autoresp-dry`</sub> | Complete | production | v1.05 | Decisions are logged on the reference deployment. |
| Auto-response enforcing blocks <sub>`al.autoresp-live`</sub> | Awaiting verification | ci | v1.05 | Off on the reference deployment. |
| Health notifications (off by default) <sub>`al.health`</sub> | Planned | none |  | Carried over from the previous roadmap. |

## Wallboards and reporting

`████████░░░░░░░░░░░░` **40%** — 2 of 5 verified complete · docs: [maps.md](maps.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Wallboards for shared screens <sub>`rep.wallboards`</sub> | Complete | production | v1.05 |  |
| One-screen overview that fits any window <sub>`rep.overview`</sub> | Complete | production | v1.55 |  |
| CSV export of tables and findings <sub>`rep.csv`</sub> | Planned | none |  |  |
| Daily summary notification <sub>`rep.daily`</sub> | Awaiting verification | ci | v1.05 |  |
| Scheduled reports (weekly traffic and security summary) <sub>`rep.scheduled`</sub> | Planned | none |  |  |

## Network exposure analysis

`████████████░░░░░░░░` **60%** — 3 of 5 verified complete · docs: [alerting.md](alerting.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Unexpected inbound services <sub>`ex.inbound`</sub> | Complete | production | v1.05 |  |
| Internet-reachable servers (port forwards, 1:1 NAT) marked in threat intel <sub>`ex.published`</sub> | Complete | production |  |  |
| Newly observed inbound services in What changed? <sub>`ex.new-services`</sub> | Complete | production | v1.42 |  |
| External exposure checks: certificate expiry for published services (own addresses, opt-in) <sub>`ex.certs`</sub> | Planned | none |  | Carried over from the previous roadmap. |
| Opt-in check of open ports on your own published addresses <sub>`ex.ports`</sub> | Planned | none |  |  |

## Performance and scalability

`█████████████░░░░░░░` **66%** — 4 of 6 verified complete · docs: [performance-benchmarks.md](performance-benchmarks.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| End-to-end pipeline benchmark: no loss up to 48,207 flows/s <sub>`perf.pipeline`</sub> | Complete | lab | v1.59 | Isolated bench stack, synthetic NetFlow v9; generator-bound. |
| Capacity planner from the server's own measurements <sub>`perf.capacity`</sub> | Complete | production | v1.28 |  |
| Overview and Countries load in seconds (per-IP caches, bounded scans) <sub>`perf.overview`</sub> | Complete | production | v1.60 |  |
| Interactive ClickHouse queries ahead of background work <sub>`perf.priority`</sub> | Complete | production | v1.60 |  |
| Detector keeps its schedule when ClickHouse queries time out <sub>`perf.detector`</sub> | Partial | production | v1.63 | The new-destination rule was fixed in v1.63; a run can still stall behind slow queries. |
| Measured CPU/RAM sizing above 500 flows/s on target hardware <sub>`perf.large`</sub> | Planned | none |  | Storage is calculated; CPU and RAM above that are not measured. |
| Several collectors or ClickHouse shards for large sites <sub>`perf.scale-out`</sub> | Deferred | none |  | One collector and one ClickHouse node handle the measured load; revisit when a site needs more. |

## Privacy and security hardening

`█████████████░░░░░░░` **66%** — 8 of 12 verified complete · docs: [privacy-hardening.md](privacy-hardening.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Secrets sealed at rest (AES-256-GCM) <sub>`sec.secrets`</sub> | Complete | production | v1.26 |  |
| TOTP 2FA, optional or required; single use under concurrency <sub>`sec.mfa`</sub> | Complete | production | v1.40 |  |
| Viewer, analyst and admin roles <sub>`sec.roles`</sub> | Awaiting verification | ci | v1.05 | One admin account on the reference deployment. |
| Per-user firewall restrictions on every page and API <sub>`sec.site-restrict`</sub> | Awaiting verification | ci | v1.53 |  |
| Append-only audit log <sub>`sec.audit`</sub> | Complete | production | v1.05 |  |
| CSRF protection, escaping and TLS front end <sub>`sec.web`</sub> | Complete | production | v1.05 |  |
| AI requests pseudonymize internal addresses; preview before sending <sub>`sec.ai-privacy`</sub> | Complete | production | v1.05 |  |
| Patched third-party images <sub>`sec.images`</sub> | Complete | production | v1.25 |  |
| Encrypted backup of data and secrets <sub>`sec.backup`</sub> | Complete | production | v1.27 |  |
| Secret scanning, push protection and dependency advisories <sub>`sec.repo`</sub> | Complete | ci | v1.26 |  |
| Independent security review <sub>`sec.review`</sub> | Planned | none |  |  |
| Single sign-on (OIDC) <sub>`sec.sso`</sub> | Planned | none |  |  |

## External integrations

`░░░░░░░░░░░░░░░░░░░░` **0%** — 0 of 6 verified complete · docs: [api.md](api.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Outbound webhook carrying findings and incidents as JSON <sub>`int.webhook`</sub> | Awaiting verification | ci |  | Delivery tested against a fake receiver; the reference deployment uses Pushover. |
| Import firewalls and sites from an OPNsense fleet manager <sub>`int.fleet-sites`</sub> | Planned | none |  | Avoids entering each firewall twice. |
| Monitoring health and findings exported to a fleet manager's view <sub>`int.fleet-health`</sub> | Planned | none |  |  |
| Incidents create or update tickets in a ticketing / PSA system <sub>`int.tickets`</sub> | Planned | none |  | The webhook channel can post incidents today; a native ticket integration is not built. |
| Device identities linked to assets in an IT documentation system <sub>`int.assets`</sub> | Planned | none |  |  |
| Read-only API tokens for other systems <sub>`int.api-tokens`</sub> | Planned | none |  | The HTTP API uses session sign-in today. |

## Installation and upgrades

`███████████░░░░░░░░░` **57%** — 4 of 7 verified complete · docs: [install.md](install.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Documented install, upgrade, rollback, backup, restore and uninstall <sub>`inst.manual`</sub> | Complete | production | v1.05 | The reference deployment was built with these steps. |
| Demo stack with synthetic data <sub>`inst.demo`</sub> | Complete | lab |  |  |
| Backward-compatible schema migrations (v5 → v13 kept every row) <sub>`inst.migrations`</sub> | Complete | production | v1.50 |  |
| Version, changelog, image tag and release tag kept consistent by tests <sub>`inst.versioning`</sub> | Complete | ci | v1.05 |  |
| Installer script for a fresh host <sub>`inst.installer`</sub> | Planned | none |  | Carried over from the previous roadmap. |
| Restore drill on a fresh VM <sub>`inst.restore-drill`</sub> | Planned | none |  | Carried over from the previous roadmap. |
| Published release images <sub>`inst.images`</sub> | Planned | none |  | Images are built locally today. |

## User interface and experience

`█████████████░░░░░░░` **66%** — 6 of 9 verified complete · docs: [README.md](README.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Light and dark mode <sub>`ui.themes`</sub> | Complete | production | v1.05 |  |
| Phone layout <sub>`ui.mobile`</sub> | Complete | production | v1.05 |  |
| Eight-entry navigation and multi-firewall picker <sub>`ui.nav`</sub> | Complete | production | v1.41 |  |
| Loading indicators on slow panels <sub>`ui.loading`</sub> | Complete | production | v1.61 |  |
| Missing firewall privilege named on every 403 <sub>`ui.permissions`</sub> | Complete | production | v1.41 |  |
| Coverage page: which telemetry arrives and what each view can see <sub>`ui.coverage`</sub> | Complete | production | v1.05 |  |
| Per-firewall onboarding test <sub>`ui.onboarding`</sub> | Awaiting verification | ci | v1.59 |  |
| Every page labels devices by identity rather than address <sub>`ui.identity-labels`</sub> | Partial | production | v1.41 | New pages and findings use the identity; older pages still show the address label. |
| Accessibility review (keyboard, contrast, screen readers) <sub>`ui.a11y`</sub> | Planned | none |  |  |

## Testing and production readiness

`███████████░░░░░░░░░` **57%** — 4 of 7 verified complete · docs: [field-validation.md](field-validation.md)

| Item | Status | Evidence | Since | Notes |
|---|---|---|---|---|
| Synthetic test suite in CI (no firewall, ClickHouse or network) <sub>`test.unit`</sub> | Complete | ci | v1.05 |  |
| Lint and secret scan on every push and pull request <sub>`test.lint`</sub> | Complete | ci | v1.05 |  |
| Running on a reference deployment (OPNsense) <sub>`test.reference`</sub> | Complete | production | v1.05 | Since 2026-10-29. |
| Development status recalculated on every push; feature commits reconciled with the roadmap <sub>`test.dev-status`</sub> | Complete | ci | v1.63 |  |
| Browser end-to-end tests against the demo <sub>`test.e2e`</sub> | Planned | none |  |  |
| A second vendor verified on hardware <sub>`test.second-vendor`</sub> | Blocked | none |  | Blocked by: No pfSense or FortiGate hardware available to the project. |
| 1.0 release criteria: installer, restore drill, second vendor verified <sub>`test.v1`</sub> | Planned | none |  | m0nitor stays pre-release until these are met. |

## Updating the roadmap

1. Change the item in [`docs/roadmap.json`](roadmap.json) in the same commit as the work: its `status`, `evidence`, `since` and `note`. Add new items with a stable id (`area.name`).
2. Run `python3 scripts/dev_status.py` and commit the regenerated files with it. CI (`lint`) fails when they are out of date.
3. **Reconciliation:** every feature commit (subject `vX.YY: …` or `feat…`) must either change `docs/roadmap.json` or carry a trailer `Roadmap: <item id>[, <item id>]` (or `Roadmap: none — <reason>`). CI checks this for every pull request and push ([dev-status workflow](../.github/workflows/dev-status.yml)).
4. A vendor moves to verified only through the [field validation](field-validation.md) procedure: change its profile in `app/netmon/vendors.py` and its `real_device` entry in the roadmap together (CI checks that they agree).

Previous roadmap items (authentication events view, IDS and firewall-log detection-test scenarios, server page DNS card, LibreNMS and NetBox adapters, certificate-expiry exposure checks, health notifications, installer and restore drill) are all carried over above.
