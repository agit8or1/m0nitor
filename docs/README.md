# m0nitor documentation

| Topic | Document |
|---|---|
| **Try it** — isolated demo with synthetic data | [demo.md](demo.md) |
| **Install**, upgrade, rollback, backup, restore, uninstall | [install.md](install.md) |
| **Configuration** — config file, what lives in the UI, secrets | [configuration.md](configuration.md) |
| **Devices** — add routers, switches and other vendors' firewalls; what is actually arriving | [devices.md](devices.md) |
| **Vendor compatibility matrix** — implementation, parser tests, lab and real-device validation per vendor | [vendor-compatibility.md](vendor-compatibility.md) |
| **Device capabilities** — VERIFIED / PARTIAL / GENERIC per vendor, protocols, parsed categories, test coverage | [vendors.md](vendors.md) |
| **Firewall setup** — OPNsense and pfSense: NetFlow, syslog, SNMP, Suricata, API user, Unbound | [opnsense-setup.md](opnsense-setup.md) |
| **Firewall API permissions** — the privileges the API user needs, per feature, and the live check | [opnsense-permissions.md](opnsense-permissions.md) |
| **Blocking** — one-time alias and rules per firewall | [BLOCKING.md](BLOCKING.md) |
| **Investigation** — device identity, what changed, incidents, baselines, threat hunting, segmentation, applications, WAN / VPN quality, search, detection tests | [investigation.md](investigation.md) |
| **Maps and traffic views** — arcs, tooltips, WAN aliases, reverse DNS | [maps.md](maps.md) |
| **Findings and alerting** — rules, notifications, suppressions, auto-response | [alerting.md](alerting.md) |
| **NAT attribution** — LAN hosts behind a shared outbound NAT address; per-firewall onboarding test and guided validation | [nat-attribution.md](nat-attribution.md) |
| **Field validation** — which vendor paths are verified on hardware, which are fixture-only, and the procedure to verify a device | [field-validation.md](field-validation.md) |
| **GeoIP** — country policy vs. enforcement | [geoip.md](geoip.md) |
| **Threat intelligence** — CVE enrichment for IDS findings and server software | [threat-intel.md](threat-intel.md) |
| **Abuse list** — addresses that repeatedly probed or attacked you: review, export, firewall feed | [abuse-list.md](abuse-list.md) |
| **Optional sources** — DNS names, Zeek, host logs | [dns-zeek-hostlogs.md](dns-zeek-hostlogs.md), [zeek-sensor.md](zeek-sensor.md) |
| **Sizing** — hardware for a site, measured reference points | [hardware-sizing.md](hardware-sizing.md) |
| **Capacity planning** — current load, what runs out first, planning a new installation | [capacity-planning.md](capacity-planning.md) |
| **Firewall resources** — SNMP discovery, manual values, export cost, monitoring profiles | [firewall-resource-requirements.md](firewall-resource-requirements.md) |
| **Benchmarks** — harness, isolated end-to-end stack, result format, published results | [performance-benchmarks.md](performance-benchmarks.md) |
| **Security and privacy** — ports, accounts, secrets, retention | [privacy-hardening.md](privacy-hardening.md), [../SECURITY.md](../SECURITY.md) |
| **Security & code quality** — engineering standards, tests and quality metrics, automated checks and reviewed exceptions, release checklist | [ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md), [TESTING.md](TESTING.md), [security-scanning.md](security-scanning.md), [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) |
| **Architecture** — components, data flow, trust boundaries | [architecture.md](architecture.md) |
| **API and storage** — HTTP API, ClickHouse and SQLite schema | [api.md](api.md) |
| **Troubleshooting** | [troubleshooting.md](troubleshooting.md) |
| **Roadmap and development status** — development completion, testing & validation and production readiness per feature, generated from [roadmap.json](roadmap.json) | [ROADMAP.md](ROADMAP.md), [roadmap-methodology.md](roadmap-methodology.md), [dev-status.json](dev-status.json) |
| **Investigation program record** — phase reports for v1.40–v1.50 | [improvement-plan.md](improvement-plan.md) |
| **Changelog** | [../CHANGELOG.md](../CHANGELOG.md) |
| **Contributing** | [../CONTRIBUTING.md](../CONTRIBUTING.md) |

Screenshots in [screenshots/](screenshots/) are taken from the demo with `demo/screenshots.py` (synthetic data,
documentation address ranges only).

## Security & code quality

Security, reliability and code quality are part of every change: automated security analysis, dependency and CVE
monitoring, secret scanning, code quality checks and regression tests run on every pull request and again weekly, and
reported issues are handled as described in the [security policy](../SECURITY.md). How the project is built and
checked: [engineering standards](ENGINEERING_STANDARDS.md) · [testing and quality metrics](TESTING.md) ·
[automated checks](security-scanning.md) · [release checklist](RELEASE_CHECKLIST.md).
