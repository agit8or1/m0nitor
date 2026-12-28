<h1 align="center">m0nitor</h1>

<p align="center">
  <b>Self-hosted traffic and security monitoring for firewalls, routers and switches — verified on OPNsense, with parsers for 20+ vendors.</b><br>
  See where your traffic goes, which servers talk to whom, and what deserves a closer look — with the evidence behind every finding.
</p>

<p align="center">
  <a href="https://github.com/agit8or1/m0nitor/actions/workflows/ci.yml?query=branch%3Amain"><img alt="Build and tests" src="https://github.com/agit8or1/m0nitor/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/agit8or1/m0nitor/actions/workflows/security.yml?query=branch%3Amain"><img alt="Security scanning" src="https://github.com/agit8or1/m0nitor/actions/workflows/security.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/agit8or1/m0nitor/actions/workflows/codeql.yml?query=branch%3Amain"><img alt="CodeQL" src="https://github.com/agit8or1/m0nitor/actions/workflows/codeql.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/agit8or1/m0nitor/actions/workflows/quality.yml?query=branch%3Amain"><img alt="Code quality" src="https://github.com/agit8or1/m0nitor/actions/workflows/quality.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/agit8or1/m0nitor/actions/workflows/weekly-audit.yml"><img alt="Weekly audit" src="https://github.com/agit8or1/m0nitor/actions/workflows/weekly-audit.yml/badge.svg"></a>
  <br>
  <a href="https://github.com/agit8or1/m0nitor/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/agit8or1/m0nitor?sort=semver"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/agit8or1/m0nitor"></a>
  <img alt="Status: pre-release" src="https://img.shields.io/badge/status-pre--release-orange">
</p>

<p align="center">
  <img src="docs/screenshots/overview-light.png" alt="m0nitor overview: bandwidth cards, world traffic map with security finding markers, and the security activity panel" width="900">
</p>

Devices only **send** telemetry — NetFlow v5/v9, IPFIX, sFlow, remote syslog and optional SNMP. m0nitor never sits in
the forwarding path: if it stops, your traffic is unaffected.

> **Pre-release.** m0nitor runs in production on the maintainer's network, but there is no installer yet and
> interfaces may change between versions. See the [roadmap](docs/ROADMAP.md) and [changelog](CHANGELOG.md).

## Development status

<!-- dev-status:start -->
<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->
<a href="docs/roadmap-methodology.md"><img src="docs/badges/development.svg" alt="Development completion: 95%"></a> <a href="docs/roadmap-methodology.md"><img src="docs/badges/testing.svg" alt="Testing & validation: 79%"></a> <a href="docs/roadmap-methodology.md"><img src="docs/badges/readiness.svg" alt="Production readiness: 63%"></a>

<a href="docs/ROADMAP.md"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">
  <img src="docs/dev-status.svg" alt="Development completion 95%, testing and validation 79%, production readiness 63%, with progress by category" width="880">
</picture></a>

**Development completion 95%** · **Testing & validation 79%** · **Production readiness 63%** — 140 current-release features (v2.13, as of 2026-12-28). 41 implemented features await verification on real traffic; 10 are not yet fully implemented; 21 future-release items are not counted.

Vendors: **1 of 24** verified on real hardware; 20 vendor parsers and 3 generic profiles pass synthetic tests only.

[Roadmap](docs/ROADMAP.md) · [How progress is measured](docs/roadmap-methodology.md) · [Vendor compatibility](docs/vendor-compatibility.md) · [Status JSON](docs/dev-status.json) · [Roadmap JSON](docs/roadmap.json)
<!-- dev-status:end -->

## Features

- **Any device, honestly labelled** — device profiles for OPNsense, pfSense, FortiGate, PAN-OS, Cisco ASA/FTD/IOS,
  Meraki, Juniper, MikroTik, UniFi, EdgeOS, VyOS, Linux, OpenWrt, SonicWall, Sophos, WatchGuard, Check Point, Huawei
  and Generic. Each shows what the device documents, what is configured and what actually arrives; vendor parsers
  normalize firewall decisions, IDS, VPN, login, configuration, interface, routing and HA events.
  → [Devices](docs/devices.md) · [Compatibility](docs/vendor-compatibility.md)
- **Traffic** — per-server bandwidth, connections with direction, protocol and port filters, countries and
  organizations, wallboards. Flow storage and the advanced flow explorer are [Akvorado](https://github.com/akvorado/akvorado).
- **World map** — inbound and outbound arcs, city-level placement, zoom up to 24×, and tooltips that list the
  busiest *source → destination* pairs with the firewall's WAN address or WAN alias, the internal servers behind it,
  and reverse DNS names. → [Maps](docs/maps.md)
- **Explainable security findings** — new countries or networks, unexpected inbound services, outbound volume,
  scanning and fan-out, beaconing, blocked-traffic patterns, Suricata IDS alerts, DNS anomalies and monitoring health.
  Every finding carries its evidence, the exact query, the baseline, alternative explanations and next steps.
  → [Findings and alerting](docs/alerting.md)
- **NAT attribution** — traffic behind a shared outbound NAT address is attributed to LAN hosts from the return path,
  with an explicit confidence tier. → [NAT attribution](docs/nat-attribution.md)
- **Investigation** — devices keep one identity across address changes; *What changed?* compares two periods;
  related findings are grouped into **incidents** you assign, resolve or dismiss; learned baselines with reviewed
  exceptions; retrospective threat hunts against indicator lists; segmentation policies checked against observed
  traffic; application dependency maps with outage impact; opt-in WAN / VPN quality probes that separate facts from
  the suspected cause; plain-English, read-only search; and detection tests on synthetic data plus rule-change replay.
  → [Investigation](docs/investigation.md)
- **Firewall context** — logged blocks by country, the live GeoIP policy (policy vs. enforcement), configuration and
  authentication events from syslog.
- **Coverage** — which telemetry is actually arriving and what each view can and cannot see, with a per-firewall
  **onboarding test** (WAN flows, LAN return flows, firewall logs, usable NAT evidence) that names the question you
  cannot answer yet and the exporter setting to check. → [NAT attribution](docs/nat-attribution.md), [field validation](docs/field-validation.md)
- **Threat intelligence** — IDS findings citing exploited CVEs (CISA KEV, EPSS) are marked; server software is matched
  against current CVEs. → [Threat intel](docs/threat-intel.md)
- **Abuse list** — external addresses that repeatedly probed or attacked you (blocked scans above a threshold, IDS and
  failed-login findings), each with when it was added and dated reasons; addresses that also have normal two-way
  traffic are held back. Review, CSV export, and a token-protected plain-text feed for firewall aliases.
  → [Abuse list](docs/abuse-list.md)
- **Optional, off by default** — approval-gated blocking through netmon's own firewall alias (an admin confirms each block; this is not two-person
  approval), auto-response into a second alias (it can create its own aliases and block rules) with a dry-run
  mode, preview-first AI analysis with pseudonymized evidence, and notifications (email, SMS, webhook, Slack, Teams,
  Discord, ntfy, Pushover).
- **Accounts** — viewer / analyst / admin roles, optional or required TOTP 2FA, an audit log, and per-user
  firewall restrictions: a user limited to some firewalls sees only their data on every page and in the API.
  → [Privacy and hardening](docs/privacy-hardening.md#accounts)

**What it does not do:** decrypt TLS, inspect payloads, see LAN-to-LAN traffic that does not cross the firewall
(unless you add the optional [Zeek sensor](docs/zeek-sensor.md)), or promise complete coverage — missing evidence is
shown as missing.

## Screenshots

All screenshots come from the isolated [demo](docs/demo.md): synthetic data and documentation address ranges only.

| | |
|---|---|
| ![Overview in dark mode](docs/screenshots/overview-dark.png) **Overview — dark mode** | ![Map tooltip listing source and destination address pairs with the WAN address and the LAN hosts behind it](docs/screenshots/map-tooltip.png) **Map tooltip — source → destination** |
| ![Security findings list with severity, evidence summary and next step](docs/screenshots/security-findings.png) **Security findings** | ![Fan-out finding behind a shared NAT address with LAN host attribution](docs/screenshots/finding-detail.png) **Finding detail — NAT attribution** |
| ![Connections table with direction, country, organization and service](docs/screenshots/connections.png) **Connections** | ![Server page with addresses and bandwidth history](docs/screenshots/server-detail.png) **Server bandwidth** |
| ![Countries map shaded by the configured GeoIP policy](docs/screenshots/countries-light.png) **Countries and GeoIP policy** | ![Coverage page with per-source health](docs/screenshots/coverage.png) **Coverage and source health** |
| ![Servers list](docs/screenshots/servers.png) **Servers** | ![Settings health page with grouped settings menu](docs/screenshots/settings.png) **Settings** |
| ![Incidents list with grouped findings, status, assignment and a Dismiss button](docs/screenshots/incidents.png) **Incidents** | ![Incident page: what happened, affected devices, why it matters, confidence and next steps](docs/screenshots/incident-detail.png) **Incident detail** |
| ![What changed: today vs yesterday, ranked changes with confidence and evidence links](docs/screenshots/what-changed.png) **What changed?** | ![Plain-English search: the question, the filters it became, and read-only results](docs/screenshots/search.png) **Plain-English search** |
| ![Application dependencies with service, evidence, first seen and confirm buttons](docs/screenshots/app-dependencies.png) **Application dependencies** | ![Detection tests: synthetic scenarios with expected vs actual and the rule's explanation](docs/screenshots/detection-test.png) **Detection tests** |
| ![Devices list: site firewall and additional devices with profile status and live telemetry per protocol](docs/screenshots/devices.png) **Devices — multi-vendor onboarding** | ![Device page: supported, configured and receiving per protocol with evidence](docs/screenshots/device-detail.png) **Device detail — evidence per protocol** |
| ![Users and 2FA: a viewer limited to one firewall](docs/screenshots/users-firewalls.png) **Users — per-user firewall restrictions** | ![Onboarding test: WAN flows, LAN return flows, firewall logs and NAT evidence per firewall](docs/screenshots/onboarding.png) **Onboarding test** |

<p align="center"><img src="docs/screenshots/mobile-overview.png" alt="Overview on a phone" width="260"><br><b>Mobile</b></p>

## Quick start

**Try the demo** — no firewall needed. It runs on an isolated Docker network with synthetic traffic:

```sh
git clone https://github.com/agit8or1/m0nitor.git && cd m0nitor
docker compose -f demo/docker-compose.yml -f demo/view.yml up -d --build
docker compose -f demo/docker-compose.yml exec -T app cat /run/demo/admin_password
# open http://127.0.0.1:8099 and sign in as admin
```

**Install for real** — follow [docs/install.md](docs/install.md) (Akvorado, the app, the TLS front end and host
helpers), then [configure your firewall](docs/opnsense-setup.md) and run Settings → Onboarding test.

## Supported devices

| Status | Devices | What works |
|---|---|---|
| **VERIFIED** | OPNsense (26.x) | everything on this page: NetFlow (per-host after NAT), filterlog, Suricata EVE, Unbound, audit/VPN/gateway logs, live GeoIP policy and inventory via API, blocking |
| **PARTIAL** | pfSense, FortiGate, PAN-OS, Cisco ASA / FTD / IOS-XE, Meraki MX, Juniper SRX, MikroTik, UniFi, EdgeOS, VyOS, Linux nftables/iptables, OpenWrt, DD-WRT, SonicWall, Sophos, WatchGuard, Check Point, Huawei | flows, SNMP and a vendor log parser tested with synthetic fixtures from the vendor's documented format — **not yet validated on hardware**; blocking only on pfSense |
| **GENERIC** | HPE Aruba, TP-Link Omada, any other router or switch | NetFlow/IPFIX/sFlow, SNMP, syslog stored and keyword-categorized; no firewall decisions |

Implementation, parser tests, lab and real-device validation per vendor: [vendor compatibility matrix](docs/vendor-compatibility.md).
Per-protocol details, firmware notes and test coverage: [docs/vendors.md](docs/vendors.md). Reports from real devices
(with a sanitized log sample) move a profile to VERIFIED.

## Security & Code Quality

Security, reliability and code quality are ongoing priorities throughout m0nitor's development. Multiple layers of
automated testing, code analysis and routine security reviews help identify potential vulnerabilities, improve
performance and keep the software reliable.

- **Routine security reviews** — regular reviews of the application code and its security controls to find potential
  weaknesses and insecure coding practices.
- **Vulnerability & CVE monitoring** — published security advisories are checked against the Python dependencies, the
  container images and the CI tooling for known vulnerabilities and emerging risks.
- **Automated code analysis** — every change is checked for coding errors, insecure patterns, improper code
  construction, unnecessary complexity and maintainability concerns.
- **Dependency & supply chain security** — third-party libraries and components are reviewed for security,
  maintenance and compatibility; dependencies are pinned by hash, digest or commit, and a software bill of materials
  is produced.
- **Credential & secret protection** — automated checks help prevent accidental exposure of passwords, API keys,
  tokens and other sensitive information.
- **Performance & efficiency** — application performance, database efficiency and resource consumption are reviewed
  and measured with a benchmark harness.
- **Automated & regression testing** — application functionality and existing security controls are tested on
  synthetic data to reduce the chance of introducing problems during development and updates.
- **AI-assisted code review** — AI-assisted development and review tools are used alongside conventional engineering
  review and automated analysis to find defects and opportunities for improvement.
- **Ongoing security audits** — routine incremental reviews and periodic comprehensive audits of the source code,
  dependencies, application security and development practices.
- **Responsible vulnerability management** — reported security concerns are investigated and prioritized by severity,
  exposure and potential impact.

We believe in transparency, continuous improvement and responsible vulnerability disclosure. No software can be
guaranteed free of vulnerabilities, but we are committed to continually improving the security, reliability and
quality of m0nitor. If you discover a potential security concern, please follow the [Security Policy](SECURITY.md) to
[report it privately](https://github.com/agit8or1/m0nitor/security/advisories/new).

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Engineering standards](docs/ENGINEERING_STANDARDS.md) ·
[Testing and quality metrics](docs/TESTING.md) · [Automated checks](docs/security-scanning.md) ·
[Release checklist](docs/RELEASE_CHECKLIST.md) · [Live results](https://github.com/agit8or1/m0nitor/actions)

## Architecture

```mermaid
flowchart LR
  FW["Firewalls, routers, switches<br>any vendor"] -- "NetFlow v5/v9 · IPFIX · sFlow" --> AK["Akvorado<br>inlet → Kafka → outlet"]
  AK --> CH[("ClickHouse")]
  FW -- "syslog (5514)" --> RS["rsyslog"] --> APP["m0nitor app<br>FastAPI · vendor parsers · detector"]
  APP -- "SNMP / HTTPS API (read; own alias only)" --> FW
  APP -- "read-only queries" --> CH
  APP --> DB[("SQLite<br>settings, findings")]
  U["Browser"] -- HTTPS --> CA["Caddy (TLS)"] --> APP
```

Requirements: a Linux VM (4 vCPU, 8 GB RAM, SSD) with Docker Engine and the compose plugin. Components: Akvorado and
ClickHouse (flows), the m0nitor app (Python 3.12, FastAPI), rsyslog and Caddy. Details and trust boundaries:
[docs/architecture.md](docs/architecture.md).

## Sizing

| Site | Flow records/s (avg) | vCPU | RAM | Disk (30-day flows) | Basis |
|---|---|---|---|---|---|
| Small office, 1 firewall | up to ~500 | 4 (min) – 8 | 8 – 16 GB | 128 GB SSD | measured on a reference installation (≈250/s) |
| Several firewalls / busy site | 500 – 5,000 | 8 | 16 GB | 250 – 500 GB SSD | storage calculated; CPU/RAM **not yet measured** |
| Large | > 5,000 | — | — | calculate | **unknown**: benchmark the target hardware |

No CPU throughput is claimed beyond what has been measured. Once installed, **Settings → System → Capacity planner**
sizes your own server from its measurements: what it handles today, what runs out first, and what a new
installation needs. See [hardware sizing](docs/hardware-sizing.md), [capacity planning](docs/capacity-planning.md),
[firewall resource requirements](docs/firewall-resource-requirements.md) and
[performance benchmarks](docs/performance-benchmarks.md).

## Documentation

| | |
|---|---|
| [Demo](docs/demo.md) · [Install, upgrade, backup, rollback](docs/install.md) · [Configuration](docs/configuration.md) | getting started |
| [Devices](docs/devices.md) · [Vendor compatibility](docs/vendor-compatibility.md) · [Protocols per vendor](docs/vendors.md) · [OPNsense / pfSense setup](docs/opnsense-setup.md) · [Blocking](docs/BLOCKING.md) · [Firewall API permissions](docs/opnsense-permissions.md) · [GeoIP](docs/geoip.md) | device side |
| [Investigation](docs/investigation.md) · [Maps](docs/maps.md) · [Findings and alerting](docs/alerting.md) · [NAT attribution](docs/nat-attribution.md) · [Threat intel](docs/threat-intel.md) · [Abuse list](docs/abuse-list.md) | using m0nitor |
| [Hardware sizing](docs/hardware-sizing.md) · [Capacity planning](docs/capacity-planning.md) · [Firewall resource requirements](docs/firewall-resource-requirements.md) · [Benchmarks](docs/performance-benchmarks.md) | sizing |
| [Architecture](docs/architecture.md) · [API and storage](docs/api.md) · [Security and privacy](docs/privacy-hardening.md) | internals |
| [Engineering standards](docs/ENGINEERING_STANDARDS.md) · [Testing and quality metrics](docs/TESTING.md) · [Automated checks](docs/security-scanning.md) · [Release checklist](docs/RELEASE_CHECKLIST.md) | engineering |
| [Troubleshooting](docs/troubleshooting.md) · [Roadmap](docs/ROADMAP.md) · [Field validation](docs/field-validation.md) · [All docs](docs/README.md) | more |

## Repository layout

```
app/                 FastAPI application (Python package "netmon"), static UI, tests with synthetic fixtures
akvorado/            overlay for an upstream Akvorado release (config/ and docker-compose-local.yml)
caddy/               TLS front end
host/                root-side helpers: site/ACL renderer, encrypted backup, optional mirror port; systemd units
demo/                isolated demo: synthetic seed, live feeder, screenshot script
bench/               benchmark harness: synthetic flow/syslog generator, isolated component and pipeline benchmarks
docs/                documentation and screenshots
config.example.yaml  example configuration (documentation and private address ranges only)
```

## Contributing and security

Contributions are welcome — read [CONTRIBUTING.md](CONTRIBUTING.md). Tests run without a firewall, ClickHouse or any
external service:

```sh
docker build --build-arg DEV=1 -t netmon-app:test app
docker run --rm --network none netmon-app:test python -m pytest -q -p no:cacheprovider tests
```

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md). Every change follows the
[engineering standards](docs/ENGINEERING_STANDARDS.md); AI coding agents read [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE). Bundled third-party files keep their own licenses — see [NOTICE](NOTICE); notably
`akvorado/config/*` remains AGPL-3.0. Country and ASN data: IPinfo (CC BY-SA 4.0); city data: DB-IP (CC BY 4.0);
map shapes: Natural Earth.

## Security assurance

[![Security checks](https://github.com/agit8or1/m0nitor/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/agit8or1/m0nitor/actions/workflows/security.yml) [![Source security evidence](https://github.com/agit8or1/m0nitor/actions/workflows/msz-source-evidence.yml/badge.svg?branch=main)](https://github.com/agit8or1/m0nitor/actions/workflows/msz-source-evidence.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/agit8or1/m0nitor/badge)](https://scorecard.dev/viewer/?uri=github.com/agit8or1/m0nitor)

See the [secure development standard](SECURITY-ASSURANCE.md), [vulnerability disclosure policy](SECURITY.md), and [CI evidence](https://github.com/agit8or1/m0nitor/actions). Workflow badges report actual runs, not a guarantee of security or certification. Source SBOMs and attestations apply to their identified source snapshot, not separate release binaries.
